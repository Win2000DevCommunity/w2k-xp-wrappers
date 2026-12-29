/*===========================================================================
  exntos_ldm_hostdriver.c -- ExNtos.sys's reader of the dynamic disks' database
  (modules/exntos/exntos_ldm.c) run on the build host, built for 32-bit x86 with
  the address and undefined behaviour sanitizers; exntos_ldm_hosttest.py builds
  and drives it.

  Input: commands from the standard input, one a line; numbers are decimal,
  bytes hexadecimal.
    disk NUMBER BYTES     a PRIVHEAD sector: kept for `volume`, its fields shown
    contents BYTES        a TOCBLOCK sector
    database FILE         the database's bytes
    volume BYTES          the volume with this identifier (16 bytes as in memory)
    where COPY SECTOR     a sector of the volume
    back DISK SECTOR      a sector of a disk
    fail N                the Nth request for memory from here on fails
  Every block of pool memory has to be given back; `end` says how many are left.
===========================================================================*/
#include "exntos.h"
#include "exntos_ldm.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DISKS_AT_MOST   16
static EXN_LDM_DISK g_disks[DISKS_AT_MOST];
static ULONG g_diskCount;
static EXN_LDM_VOLUME *g_volume;
static int g_blocks, g_failAt;

PVOID __stdcall ExAllocatePoolWithTag(int poolType, ULONG bytes, ULONG tag)
{
    PVOID block;
    (void)poolType; (void)tag;
    if (g_failAt != 0 && --g_failAt == 0) return NULL;
    block = malloc(bytes);
    memset(block, 0xCC, bytes);             /* pool memory is not zero */
    g_blocks++;
    return block;
}
void __stdcall ExFreePool(PVOID block)
{
    g_blocks--;
    free(block);
}

static unsigned int ReadBytes(const char *text, UCHAR *bytes, unsigned int capacity)
{
    unsigned int count = 0, value;
    while (*text == ' ') text++;
    while (count < capacity && sscanf(text, "%2x", &value) == 1) {
        bytes[count++] = (UCHAR)value;
        text += 2;
    }
    return count;
}

/* The bytes of a file in a block of exactly this size, so that a step beyond is seen. */
static UCHAR *ReadFileBytes(const char *path, ULONG *length)
{
    FILE *file = fopen(path, "rb");
    UCHAR *bytes;
    long size;
    fseek(file, 0, SEEK_END);
    size = ftell(file);
    rewind(file);
    bytes = (UCHAR *)malloc((size_t)size);
    *length = (ULONG)fread(bytes, 1, (size_t)size, file);
    fclose(file);
    return bytes;
}

int main(void)
{
    static char line[0x4000];
    EXN_LDM_DATABASE database = { NULL, 0 };
    while (fgets(line, sizeof(line), stdin) != NULL) {
        ULONG number, first, count;
        unsigned long long sector, answer, inARow;
        char *argument = strchr(line, ' ');
        line[strcspn(line, "\n")] = 0;
        if (argument != NULL) *argument++ = 0;
        else argument = line + strlen(line);
        if (strcmp(line, "disk") == 0) {
            UCHAR *sectorBytes = (UCHAR *)malloc(EXN_SECTOR_BYTES);
            EXN_LDM_DISK *disk = &g_disks[g_diskCount];
            memset(sectorBytes, 0, EXN_SECTOR_BYTES);
            number = strtoul(argument, &argument, 10);
            ReadBytes(argument, sectorBytes, EXN_SECTOR_BYTES);
            disk->DiskNumber = number;
            if (ExnReadLdmHeader(sectorBytes, disk) && g_diskCount < DISKS_AT_MOST - 1) {
                printf("disk %s %s %llu %llu %d\n", disk->DiskId, disk->GroupId, disk->FirstDataSector, disk->DatabaseSector,
                       ExnIsSameDiskGroup(disk, &g_disks[0]));
                g_diskCount++;
            } else printf("disk no\n");
            free(sectorBytes);
        } else if (strcmp(line, "contents") == 0) {
            UCHAR *sectorBytes = (UCHAR *)malloc(EXN_SECTOR_BYTES);
            memset(sectorBytes, 0, EXN_SECTOR_BYTES);
            ReadBytes(argument, sectorBytes, EXN_SECTOR_BYTES);
            if (ExnReadLdmContents(sectorBytes, &first, &count)) printf("contents %lu %lu\n", (unsigned long)first, (unsigned long)count);
            else printf("contents no\n");
            free(sectorBytes);
        } else if (strcmp(line, "database") == 0) {
            free((void *)database.Bytes);
            database.Bytes = ReadFileBytes(argument, &database.Length);
            printf("database %lu\n", (unsigned long)database.Length);
        } else if (strcmp(line, "volume") == 0) {
            EXN_GUID identifier;
            NTSTATUS status;
            if (g_volume != NULL) ExFreePool(g_volume);
            ReadBytes(argument, (UCHAR *)&identifier, sizeof(identifier));
            status = ExnFindLdmVolume(&database, &identifier, g_disks, g_diskCount, &g_volume);
            printf("volume %08lx", (unsigned long)status);
            if (g_volume != NULL) printf(" %llu %lu %lu", g_volume->Sectors, (unsigned long)g_volume->CopyCount, (unsigned long)g_volume->PieceCount);
            printf("\n");
        } else if (strcmp(line, "where") == 0) {
            number = strtoul(argument, &argument, 10);
            sector = strtoull(argument, NULL, 10);
            if (g_volume != NULL && number < EXN_LDM_COPIES_AT_MOST &&
                ExnLocateVolumeSector(g_volume, number, sector, &first, &answer, &inARow))
                printf("where %lu %llu %llu\n", (unsigned long)first, answer, inARow);
            else printf("where no\n");
        } else if (strcmp(line, "back") == 0) {
            number = strtoul(argument, &argument, 10);
            sector = strtoull(argument, NULL, 10);
            if (g_volume != NULL && ExnFindVolumeSector(g_volume, number, sector, &answer)) printf("back %llu\n", answer);
            else printf("back no\n");
        } else if (strcmp(line, "fail") == 0) {
            g_failAt = atoi(argument);
        } else if (strcmp(line, "forget") == 0) {
            g_diskCount = 0;
        } else if (strcmp(line, "end") == 0) {
            if (g_volume != NULL) ExFreePool(g_volume);
            free((void *)database.Bytes);
            printf("end %d\n", g_blocks);
            return 0;
        }
        fflush(stdout);
    }
    return 1;
}
