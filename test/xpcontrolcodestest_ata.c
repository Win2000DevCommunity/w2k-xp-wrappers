/*===========================================================================
  xpcontrolcodestest_ata.c -- /ata [DISK] of XPCODES.EXE: Windows XP's ATA
                              pass-through (IOCTL_ATA_PASS_THROUGH,
                              IOCTL_ATA_PASS_THROUGH_DIRECT).

  For every hard disk on an IDE channel commands that change nothing: what the
  drive says about itself, reads in every protocol compared with ReadFile,
  registers with a second value, commands the drive refuses, the rules for a
  request, a command that never ends; then the first CD-ROM drive. On the
  scratch disk DISK writes in every protocol, too.
===========================================================================*/
#include "xpcontrolcodestest.h"

__declspec(dllimport) DWORD   WINAPI GetTickCount(VOID);

#define SCSI_GET_ADDRESS                0x00041018UL
#define ERROR_REVISION_MISMATCH_        1306UL
#define ERROR_NO_SYSTEM_RESOURCES_      1450UL
#define SECTOR                          512u
#define DATA_AT_MOST                    0x10000u

typedef struct { PASS_THROUGH Header; DWORD Between[2]; BYTE Data[DATA_AT_MOST]; } REQUEST;
#define DATA_PLACE                      ((DWORD)(ULONG_PTR)((REQUEST *)0)->Data)

static REQUEST g_request;
static BYTE    g_data[DATA_AT_MOST], g_expected[DATA_AT_MOST];
static WORD    g_identity[256];                         /* the drive's answer to IDENTIFY      */
static DWORD   g_returned;

static void Describe(BYTE command, WORD flags, DWORD length)
{
    memset(&g_request, 0, sizeof(g_request));
    g_request.Header.Length = sizeof(PASS_THROUGH);
    g_request.Header.Flags = flags;
    g_request.Header.DataLength = length;
    g_request.Header.TimeOut = 10;
    g_request.Header.DataPlace = DATA_PLACE;
    g_request.Header.Current[COMMAND] = command;
}

/* The first sector of a command, and how many there are. */
static void Address(DWORD lowSector, DWORD highSector, DWORD count, BOOL is48Bit)
{
    PASS_THROUGH *header = &g_request.Header;
    header->Current[COUNT] = (BYTE)count;
    header->Current[LBA_LOW] = (BYTE)lowSector;
    header->Current[LBA_MID] = (BYTE)(lowSector >> 8);
    header->Current[LBA_HIGH] = (BYTE)(lowSector >> 16);
    header->Current[DRIVE] = LBA_ADDRESSES;
    if (is48Bit) {
        header->Previous[COUNT] = (BYTE)(count >> 8);
        header->Previous[LBA_LOW] = (BYTE)(lowSector >> 24);
        header->Previous[LBA_MID] = (BYTE)highSector;
        header->Previous[LBA_HIGH] = (BYTE)(highSector >> 8);
    } else {
        header->Current[DRIVE] |= (BYTE)(lowSector >> 24 & 0x0F);
    }
}

static DWORD Send(HANDLE device)
{
    DWORD length = DATA_PLACE + g_request.Header.DataLength;
    return Ask(device, ATA_PASS_THROUGH, &g_request, length, &g_request, length, &g_returned);
}

/* The same with the data at an address. */
static DWORD SendDirect(HANDLE device, void *data)
{
    PASS_THROUGH header = g_request.Header;
    DWORD error;
    header.DataPlace = (DWORD)(ULONG_PTR)data;
    error = Ask(device, ATA_PASS_THROUGH_DIRECT, &header, sizeof(header), &header, sizeof(header), &g_returned);
    if (error == 0) g_request.Header = header;
    return error;
}

/* The drive has done the command and says nothing is wrong. */
static BOOL DriveIsContent(void)
{
    return (g_request.Header.Current[STATUS] & 0xE1) == 0x40;   /* ready; not busy, no fault, no error */
}

static BOOL ReadSectors(HANDLE disk, DWORD sector, DWORD count)
{
    LONG high = (LONG)(sector >> 23);
    DWORD read = 0;
    memset(g_expected, 0xEE, sizeof(g_expected));
    SetFilePointer(disk, (LONG)(sector << 9), &high, 0);
    return ReadFile(disk, g_expected, count * SECTOR, &read, NULL) && read == count * SECTOR;
}

/*---------------------------------------------------------------------------
  Commands that change nothing.
---------------------------------------------------------------------------*/
static BOOL Knows48Bit(void) { return (g_identity[83] & 0xC400) == 0x4400; }

static void TestIdentify(HANDLE disk)
{
    Describe(0xEC, FLAG_DATA_IN, SECTOR);
    if (!Same("identify", Send(disk), 0)) return;
    Same("identify-bytes", g_returned, DATA_PLACE + SECTOR);
    Same("identify-length", g_request.Header.DataLength, SECTOR);
    Data("identify-registers", g_request.Header.Current, 8);
    Data("identify-previous", g_request.Header.Previous, 8);
    Check(DriveIsContent(), "identify-status", g_request.Header.Current[STATUS]);
    memcpy(g_identity, g_request.Data, SECTOR);
    Check((g_identity[0] & 0x8000) == 0, "identify-is-a-disk", g_identity[0]);
    Info("identify-knows-48-bit-commands", Knows48Bit());
    Describe(0xEC, FLAG_DATA_IN | FLAG_DRDY_REQUIRED, SECTOR);
    memset(g_data, 0xEE, SECTOR);
    if (Same("identify-direct", SendDirect(disk, g_data), 0)) {
        Same("identify-direct-bytes", g_returned, sizeof(PASS_THROUGH));
        Check(SameBytes(g_data, g_identity, SECTOR), "identify-direct-is-the-same", g_data[0]);
        Same("identify-direct-keeps-the-address", g_request.Header.DataPlace, (DWORD)(ULONG_PTR)g_data);
    }
    /* An odd place in the caller's memory, and one across two pages. */
    Describe(0xEC, FLAG_DATA_IN, SECTOR);
    memset(g_data, 0xEE, 0x2000);
    Info("identify-direct-across-pages", SendDirect(disk, (BYTE *)(((ULONG_PTR)g_data + 0xFFF & ~(ULONG_PTR)0xFFF) + 0xF00)));
    Info("identify-direct-odd-address", SendDirect(disk, g_data + 1));
}

static void TestCommandsWithoutData(HANDLE disk)
{
    DWORD sectors = g_identity[60] | (DWORD)g_identity[61] << 16, last;
    PASS_THROUGH *header = &g_request.Header;

    Describe(0xE5, 0, 0);                               /* CHECK POWER MODE                    */
    Same("power-mode", Send(disk), 0);
    Same("power-mode-bytes", g_returned, sizeof(PASS_THROUGH));
    Same("power-mode-is-active", header->Current[COUNT], 0xFF);
    Check(DriveIsContent(), "power-mode-status", header->Current[STATUS]);
    Describe(0xF8, 0, 0);                               /* READ NATIVE MAX ADDRESS             */
    header->Current[DRIVE] = LBA_ADDRESSES;
    Same("last-sector", Send(disk), 0);
    last = header->Current[LBA_LOW] | (DWORD)header->Current[LBA_MID] << 8 | (DWORD)header->Current[LBA_HIGH] << 16 |
           (DWORD)(header->Current[DRIVE] & 0x0F) << 24;
    Check(last + 1 == sectors, "last-sector-is-the-disk's", last - sectors);
    Describe(0xE7, 0, 0);                               /* FLUSH CACHE                         */
    Same("flush", Send(disk), 0);
    Check(DriveIsContent(), "flush-status", header->Current[STATUS]);
    if (Knows48Bit()) {
        Describe(0x27, FLAG_48BIT, 0);                  /* READ NATIVE MAX ADDRESS EXT         */
        header->Current[DRIVE] = LBA_ADDRESSES;
        Same("last-sector-48-bit", Send(disk), 0);
        last = header->Current[LBA_LOW] | (DWORD)header->Current[LBA_MID] << 8 | (DWORD)header->Current[LBA_HIGH] << 16 |
               (DWORD)header->Previous[LBA_LOW] << 24;
        Check(last + 1 == (g_identity[100] | (DWORD)g_identity[101] << 16), "last-sector-48-bit-is-the-disk's", last - sectors);
        Same("last-sector-48-bit-higher", header->Previous[LBA_MID] | (DWORD)header->Previous[LBA_HIGH] << 8, 0);
        Describe(0xEA, FLAG_48BIT, 0);                  /* FLUSH CACHE EXT                     */
        Same("flush-48-bit", Send(disk), 0);
        Check(DriveIsContent(), "flush-48-bit-status", header->Current[STATUS]);
    }
    Describe(0xB0, 0, 0);                               /* SMART RETURN STATUS                 */
    header->Current[FEATURES] = 0xDA;
    header->Current[LBA_MID] = 0x4F;
    header->Current[LBA_HIGH] = 0xC2;
    Same("health", Send(disk), 0);
    Data("health-registers", header->Current, 8);
    if (DriveIsContent()) {
        BYTE sum = 0;
        DWORD index;
        Check(header->Current[LBA_MID] == 0x4F && header->Current[LBA_HIGH] == 0xC2, "health-is-good", header->Current[LBA_MID]);
        Describe(0xB0, FLAG_DATA_IN, SECTOR);           /* SMART READ DATA                     */
        header->Current[FEATURES] = 0xD0;
        header->Current[LBA_MID] = 0x4F;
        header->Current[LBA_HIGH] = 0xC2;
        Same("health-data", Send(disk), 0);
        for (index = 0; index < SECTOR; index++) sum += g_request.Data[index];
        Same("health-data-checksum", sum, 0);
    }
}

/* One command that reads, compared with ReadFile. */
static void CheckReading(HANDLE disk, const char *check, const char *same, BYTE command, WORD flags, DWORD sector, DWORD count, BOOL isDirect)
{
    DWORD error;
    Describe(command, FLAG_DATA_IN | flags, count * SECTOR);
    Address(sector, 0, count, (flags & FLAG_48BIT) != 0);
    memset(isDirect ? g_data : g_request.Data, 0xEE, count * SECTOR);
    error = isDirect ? SendDirect(disk, g_data) : Send(disk);
    Same(check, error, 0);
    if (error != 0) return;
    if (!DriveIsContent()) Data("reading-registers", g_request.Header.Current, 8);
    Check(ReadSectors(disk, sector, count) && SameBytes(isDirect ? g_data : g_request.Data, g_expected, count * SECTOR) &&
          g_request.Header.DataLength == count * SECTOR, same, count);
}

static void TestReading(HANDLE disk)
{
    DWORD multiple = (g_identity[59] & 0x100) != 0 ? g_identity[59] & 0xFF : 0;
    CheckReading(disk, "read-1", "read-1-same", 0x20, 0, 0, 1, FALSE);
    CheckReading(disk, "read-1-direct", "read-1-direct-same", 0x20, 0, 63, 1, TRUE);
    Info("sectors-at-a-time", multiple);
    if (multiple != 0) {
        CheckReading(disk, "read-multiple", "read-multiple-same", 0xC4, 0, 0, multiple, FALSE);
        CheckReading(disk, "read-multiple-3-times", "read-multiple-3-times-same", 0xC4, 0, 32, 3 * multiple, TRUE);
        CheckReading(disk, "read-multiple-and-1", "read-multiple-and-1-same", 0xC4, 0, 40, multiple + 1, FALSE);
    }
    CheckReading(disk, "read-dma", "read-dma-same", 0xC8, FLAG_USE_DMA, 0, 8, FALSE);
    CheckReading(disk, "read-dma-direct", "read-dma-direct-same", 0xC8, FLAG_USE_DMA, 17, 128, TRUE);
    if (Knows48Bit()) {
        CheckReading(disk, "read-48-bit", "read-48-bit-same", 0x24, FLAG_48BIT, 1, 1, FALSE);
        if (multiple != 0) CheckReading(disk, "read-multiple-48-bit", "read-multiple-48-bit-same", 0x29, FLAG_48BIT, 2, multiple, FALSE);
        CheckReading(disk, "read-dma-48-bit", "read-dma-48-bit-same", 0x25, FLAG_48BIT | FLAG_USE_DMA, 63, 128, TRUE);
        /* An address far behind the end, whose lower half is a sector of the
           disk: only a drive that got both halves refuses it. */
        Describe(0x24, FLAG_48BIT | FLAG_DATA_IN, SECTOR);
        Address(1, 0x1234, 1, TRUE);
        Same("read-behind-the-end", Send(disk), 0);
        Check((g_request.Header.Current[STATUS] & 1) != 0, "read-behind-the-end-is-refused", g_request.Header.Current[STATUS]);
        Same("read-behind-the-end-length", g_request.Header.DataLength, 0);
    }
}

/*---------------------------------------------------------------------------
  What is refused, by the drive and by the driver.
---------------------------------------------------------------------------*/
static void TestRefusals(HANDLE disk)
{
    PASS_THROUGH *header = &g_request.Header;
    Describe(0x02, 0, 0);                               /* no command of any drive             */
    Same("unknown-command", Send(disk), 0);
    Check((header->Current[STATUS] & 1) != 0 && (header->Current[ERROR_REGISTER] & 4) != 0, "unknown-command-is-aborted",
          header->Current[STATUS] << 8 | header->Current[ERROR_REGISTER]);
    Same("unknown-command-bytes", g_returned, sizeof(PASS_THROUGH));
    Describe(0x02, FLAG_DATA_IN, SECTOR);
    Same("unknown-command-in", Send(disk), 0);
    Check((header->Current[STATUS] & 1) != 0, "unknown-command-in-is-aborted", header->Current[STATUS]);
    Same("unknown-command-in-length", header->DataLength, 0);
    Same("unknown-command-in-bytes", g_returned, DATA_PLACE);
    Describe(0x20, FLAG_DATA_IN, SECTOR);               /* a sector that is not there          */
    Address(0x0FFFFFFF, 0, 1, FALSE);
    Same("no-such-sector", Send(disk), 0);
    Check((header->Current[STATUS] & 1) != 0, "no-such-sector-is-refused", header->Current[STATUS]);

    Describe(0xE5, 0, 0);
    Same("input-too-small", Ask(disk, ATA_PASS_THROUGH, &g_request, sizeof(PASS_THROUGH) - 1, &g_request, sizeof(g_request), &g_returned),
         ERROR_INVALID_PARAMETER_);
    Same("no-input", Ask(disk, ATA_PASS_THROUGH, NULL, 0, NULL, 0, &g_returned), ERROR_INVALID_PARAMETER_);
    header->Length = sizeof(PASS_THROUGH) + 4;
    Same("wrong-length", Send(disk), ERROR_REVISION_MISMATCH_);
    header->Length = sizeof(PASS_THROUGH);
    header->TimeOut = 0;
    Same("no-time", Send(disk), ERROR_INVALID_PARAMETER_);
    header->TimeOut = 0x1A5E1;
    Same("too-much-time", Send(disk), ERROR_INVALID_PARAMETER_);
    header->TimeOut = 0x1A5E0;
    Same("much-time", Send(disk), 0);

    Describe(0xEC, FLAG_DATA_IN, SECTOR);
    header->DataPlace = sizeof(PASS_THROUGH) - 8;
    Same("data-in-the-structure", Send(disk), ERROR_INVALID_PARAMETER_);
    header->DataPlace = sizeof(PASS_THROUGH);
    Same("data-behind-the-structure", Ask(disk, ATA_PASS_THROUGH, &g_request, sizeof(PASS_THROUGH), &g_request, sizeof(PASS_THROUGH) + SECTOR,
                                          &g_returned), 0);
    Same("data-behind-the-structure-bytes", g_returned, sizeof(PASS_THROUGH) + SECTOR);
    Describe(0xEC, FLAG_DATA_IN, SECTOR);
    Same("output-too-small", Ask(disk, ATA_PASS_THROUGH, &g_request, sizeof(PASS_THROUGH), &g_request, DATA_PLACE + SECTOR - 1, &g_returned),
         ERROR_INVALID_PARAMETER_);
    Describe(0xEC, FLAG_DATA_IN, SECTOR);
    header->DataPlace = DATA_PLACE + 1;
    Info("odd-place", Ask(disk, ATA_PASS_THROUGH, &g_request, sizeof(PASS_THROUGH), &g_request, DATA_PLACE + SECTOR + 1, &g_returned));
    Describe(0xEC, FLAG_DATA_IN, SECTOR + 1);
    Info("odd-length", Send(disk));
    Describe(0x30, FLAG_DATA_OUT, SECTOR);              /* never sent: the data are not there  */
    Address(0x0FFFFFFF, 0, 1, FALSE);
    Same("input-without-the-data", Ask(disk, ATA_PASS_THROUGH, &g_request, DATA_PLACE + SECTOR - 1, &g_request, sizeof(g_request), &g_returned),
         ERROR_INVALID_PARAMETER_);
    Describe(0xEC, FLAG_DATA_IN, 0x02000000);
    Same("far-too-much-data", SendDirect(disk, g_data), ERROR_INVALID_PARAMETER_);
    Describe(0xEC, FLAG_DATA_IN, SECTOR);
    Same("no-address", SendDirect(disk, NULL), ERROR_NO_SYSTEM_RESOURCES_);
    Describe(0xEC, FLAG_DATA_IN, SECTOR);
    Same("address-of-windows", SendDirect(disk, (void *)(ULONG_PTR)0x80000000UL), ERROR_NO_SYSTEM_RESOURCES_);
}

static void TestRights(DWORD number)
{
    HANDLE disk = OpenDisk(number, GENERIC_READ_);
    Describe(0xE5, 0, 0);
    Same("only-for-reading", disk == INVALID_HANDLE_VALUE_ ? GetLastError() : Send(disk), ERROR_ACCESS_DENIED_);
    CloseHandle(disk);
}

/* A caller that wants more than the drive has to give, and more than the
   driver takes at one interrupt: the drive falls silent, the time runs out, the
   registers tell how the drive was then, and the channel works as before. */
static void TestTimeOut(HANDLE disk)
{
    DWORD began = GetTickCount();
    Describe(0xEC, FLAG_DATA_IN, DATA_AT_MOST);
    g_request.Header.TimeOut = 2;
    Same("never-ending-command", Send(disk), 0);
    Data("never-ending-command-registers", g_request.Header.Current, 8);
    Data("never-ending-command-previous", g_request.Header.Previous, 8);
    Same("never-ending-command-length", g_request.Header.DataLength, 0);
    Check(GetTickCount() - began < 60000, "never-ending-command-ended", (GetTickCount() - began) / 1000);
    Describe(0xE5, 0, 0);
    Same("after-the-time-out", Send(disk), 0);
    CheckReading(disk, "read-after-the-time-out", "read-after-the-time-out-same", 0x20, 0, 0, 1, FALSE);
}

/*---------------------------------------------------------------------------
  The scratch disk: near its end, where the other parts have nothing.
---------------------------------------------------------------------------*/
static void CheckWriting(HANDLE disk, const char *check, const char *same, BYTE command, WORD flags, DWORD count, BOOL isDirect)
{
    static DWORD run;
    static BYTE before[SECTOR], behind[SECTOR];
    DWORD sectors = g_identity[60] | (DWORD)g_identity[61] << 16, sector = sectors - 400 + run % 7, index, error;
    BYTE *data = isDirect ? g_data : g_request.Data;
    run++;
    if (!ReadSectors(disk, sector - 1, 1)) return;
    memcpy(before, g_expected, SECTOR);
    ReadSectors(disk, sector + count, 1);
    memcpy(behind, g_expected, SECTOR);
    Describe(command, FLAG_DATA_OUT | flags, count * SECTOR);
    Address(sector, 0, count, (flags & FLAG_48BIT) != 0);
    for (index = 0; index < count * SECTOR; index++) data[index] = (BYTE)(index * 7 + (index >> 9) * 31 + run * 13);
    error = isDirect ? SendDirect(disk, g_data) : Send(disk);
    Same(check, error, 0);
    if (error != 0) return;
    if (!DriveIsContent()) Data("writing-registers", g_request.Header.Current, 8);
    Same("written-length", g_request.Header.DataLength, count * SECTOR);
    ReadSectors(disk, sector, count);
    for (index = 0; index < count * SECTOR && g_expected[index] == (BYTE)(index * 7 + (index >> 9) * 31 + run * 13); index++) ;
    Check(index == count * SECTOR, same, index);
    ReadSectors(disk, sector - 1, 1);
    Check(SameBytes(before, g_expected, SECTOR), "sector-before-is-unchanged", 0);
    ReadSectors(disk, sector + count, 1);
    Check(SameBytes(behind, g_expected, SECTOR), "sector-behind-is-unchanged", 0);
}

static void TestAtaWriting(DWORD number)
{
    DWORD multiple = (g_identity[59] & 0x100) != 0 ? g_identity[59] & 0xFF : 0;
    HANDLE disk = OpenDisk(number, GENERIC_READ_ | GENERIC_WRITE_);
    if (!Check(disk != INVALID_HANDLE_VALUE_ && IsScratchDisk(disk), "is-a-scratch-disk", GetLastError())) return;
    CheckWriting(disk, "write-1", "write-1-same", 0x30, 0, 1, FALSE);
    CheckWriting(disk, "write-1-direct", "write-1-direct-same", 0x30, 0, 1, TRUE);
    if (multiple != 0) {
        CheckWriting(disk, "write-multiple", "write-multiple-same", 0xC5, 0, multiple, FALSE);
        CheckWriting(disk, "write-multiple-4-times", "write-multiple-4-times-same", 0xC5, 0, 4 * multiple, TRUE);
        CheckWriting(disk, "write-multiple-and-3", "write-multiple-and-3-same", 0xC5, 0, multiple + 3, FALSE);
    }
    CheckWriting(disk, "write-2", "write-2-same", 0x30, 0, 2, FALSE);
    CheckWriting(disk, "write-dma", "write-dma-same", 0xCA, FLAG_USE_DMA, 128, FALSE);
    CheckWriting(disk, "write-dma-direct", "write-dma-direct-same", 0xCA, FLAG_USE_DMA, 33, TRUE);
    if (Knows48Bit()) {
        CheckWriting(disk, "write-48-bit", "write-48-bit-same", 0x34, FLAG_48BIT, 1, FALSE);
        if (multiple != 0) CheckWriting(disk, "write-multiple-48-bit", "write-multiple-48-bit-same", 0x39, FLAG_48BIT, 2 * multiple, FALSE);
        CheckWriting(disk, "write-dma-48-bit", "write-dma-48-bit-same", 0x35, FLAG_48BIT | FLAG_USE_DMA, 64, TRUE);
    }
    /* Windows XP sends a drive as many sectors at a time as for WRITE MULTIPLE,
       and these commands go wrong. */
    if (IS_WINDOWS_XP()) Info("write-more-than-2-not-tried", 0);
    else {
        CheckWriting(disk, "write-40", "write-40-same", 0x30, 0, 40, TRUE);
        if (Knows48Bit()) CheckWriting(disk, "write-5-48-bit", "write-5-48-bit-same", 0x34, FLAG_48BIT, 5, FALSE);
    }
    CheckReading(disk, "read-after-writing", "read-after-writing-same", 0xC8, FLAG_USE_DMA, 0, 8, FALSE);
    CloseHandle(disk);
}

/*---------------------------------------------------------------------------
  A drive that takes SCSI commands.
---------------------------------------------------------------------------*/
static void TestPacketDrive(void)
{
    PASS_THROUGH *header = &g_request.Header;
    HANDLE drive = OpenCdRomItself();
    g_prefix = "cdrom0";
    if (drive == INVALID_HANDLE_VALUE_) { Info("no-drive", GetLastError()); return; }
    Describe(0xA1, FLAG_DATA_IN, SECTOR);               /* IDENTIFY PACKET DEVICE              */
    if (Same("identify-packet-device", Send(drive), 0)) {
        Check((*(WORD *)g_request.Data & 0xC000) == 0x8000, "identify-packet-device-is-one", *(WORD *)g_request.Data);
        Data("identify-packet-device-registers", header->Current, 8);
        Data("identify-packet-device-previous", header->Previous, 8);
    }
    Describe(0xEC, FLAG_DATA_IN, SECTOR);               /* refused, with the signature of such a drive */
    Same("identify", Send(drive), 0);
    Check((header->Current[STATUS] & 1) != 0 && header->Current[LBA_MID] == 0x14 && header->Current[LBA_HIGH] == 0xEB,
          "identify-is-refused", header->Current[STATUS]);
    Describe(0xE5, 0, 0);
    Same("power-mode", Send(drive), 0);
    Data("power-mode-registers", header->Current, 8);
    Describe(0x27, FLAG_48BIT, 0);
    Info("no-48-bit-commands", Send(drive));
    CloseHandle(drive);
}

void TestAta(DWORD number)
{
    static const char *const kDisks[] = { "disk0", "disk1", "disk2", "disk3" };
    DWORD disk;
    BYTE address[8];
    g_disk = number;
    for (disk = 0; disk < 4; disk++) {
        HANDLE device = OpenDisk(disk, GENERIC_READ_ | GENERIC_WRITE_);
        if (device == INVALID_HANDLE_VALUE_) continue;
        g_prefix = kDisks[disk];
        TestIdentify(device);
        if (g_identity[60] != 0 || g_identity[61] != 0) {
            Same("address", Ask(device, SCSI_GET_ADDRESS, NULL, 0, address, sizeof(address), &g_returned), 0);
            Check(address[5] == g_request.Header.PathId && address[6] == g_request.Header.TargetId && address[7] == g_request.Header.Lun,
                  "address-is-told", address[6]);
            TestCommandsWithoutData(device);
            TestReading(device);
            TestRefusals(device);
            TestRights(disk);
            if (number != 0 && disk == number) {        /* 0: there is no scratch disk */
                TestAtaWriting(disk);
                TestTimeOut(device);
            }
        }
        CloseHandle(device);
        memset(g_identity, 0, sizeof(g_identity));
    }
    TestPacketDrive();
}
