/*============================================================================
 * exntos_partition.c -- Windows XP's partition-table exports for drivers
 *                       built for Windows XP: HalExamineMBR,
 *                       IoAssignDriveLetters, IoReadPartitionTable,
 *                       IoSetPartitionInformation, IoWritePartitionTable.
 *
 * WHY
 * ---
 * Disk drivers and the filters that sit on them read and write the master
 * boot record's partition table through five routines that came with the HAL
 * in Windows NT: examine the MBR for a disk-manager signature (EZ-Drive,
 * OnTrack), read the partition table, change one partition's type, write the
 * table back, and assign the drive letters at boot. A driver built for
 * Windows 2000 reaches them through the HAL's dispatch table -- the DDK's
 * ntddk.h defines IoReadPartitionTable as HALDISPATCH->HalIoReadPartitionTable
 * and so on -- while Windows XP's kernel exports each one by name (its
 * ntddk.h declares them as FASTCALL functions), so a driver built for Windows
 * XP imports them from ntoskrnl.exe and does not load on Windows 2000.
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, read with its symbols)
 * ---------------------------------------------------------------------
 * Its exported HalExamineMBR, IoAssignDriveLetters, IoReadPartitionTable,
 * IoSetPartitionInformation and IoWritePartitionTable are the kernel's own
 * implementations -- the routines the HAL dispatch table's entries point at
 * by default (xHalExamineMBR and its siblings in Windows 2000's kernel) --
 * with the same FASTCALL arguments:
 *   HalExamineMBR(DeviceObject, SectorSize, MBRTypeIdentifier, &Buffer)
 *   IoAssignDriveLetters(LoaderBlock, NtDeviceName, NtSystemPath,
 *                        NtSystemPathString)
 *   IoReadPartitionTable(DeviceObject, SectorSize, ReturnRecognizedPartitions,
 *                        &PartitionBuffer)
 *   IoSetPartitionInformation(DeviceObject, SectorSize, PartitionNumber,
 *                             PartitionType)
 *   IoWritePartitionTable(DeviceObject, SectorSize, SectorsPerTrack,
 *                         NumberOfHeads, PartitionBuffer)
 *
 * ON WINDOWS 2000
 * ---------------
 * Each name is Windows 2000's own routine, reached exactly the way a driver
 * built for Windows 2000 reaches it: through the entry of the HAL dispatch
 * table (the kernel's exported HalDispatchTable, version 1 or later) --
 *     +0x14 HalExamineMBR             +0x18 HalIoAssignDriveLetters
 *     +0x1C HalIoReadPartitionTable   +0x20 HalIoSetPartitionInformation
 *     +0x24 HalIoWritePartitionTable
 * (the offsets of Windows 2000's own HAL_DISPATCH, whose entries the SP4
 * kernel fills with xHalExamineMBR ... xHalIoWritePartitionTable, all
 * FASTCALL with the arguments above). The routine below jumps to the entry
 * with the caller's registers and stack untouched, so the entry returns
 * straight to the driver and pops its own stack arguments: the driver gets
 * Windows 2000's partition code -- or a HAL's replacement for it, which
 * Windows 2000's own disk drivers would get too.
 *============================================================================*/
#include "exntos.h"

/* The HAL dispatch table: its version and the five entries, at the offsets
   of Windows 2000's HAL_DISPATCH (ntddk.h). */
#define HAL_DISPATCH_VERSION                    0x00
#define HAL_DISPATCH_EXAMINE_MBR                0x14
#define HAL_DISPATCH_IO_ASSIGN_DRIVE_LETTERS    0x18
#define HAL_DISPATCH_IO_READ_PARTITION_TABLE    0x1C
#define HAL_DISPATCH_IO_SET_PARTITION_INFO      0x20
#define HAL_DISPATCH_IO_WRITE_PARTITION_TABLE   0x24
#define HAL_DISPATCH_FIRST_VERSION_WITH_THEM    1

/* The kernel's variable itself (dllimport data: the name is the table). */
__declspec(dllimport) extern ULONG HalDispatchTable;

/*----------------------------------------------------------------------------
 * The five routines: one indirect jump each, through the import slot of
 * HalDispatchTable (the table's address), to the table's entry. ECX and EDX
 * carry the first two arguments as the caller put them; the stack arguments
 * and the return address stay where the caller left them.
 *--------------------------------------------------------------------------*/
#define EXN_STRINGIFY_VALUE(text)   #text
#define EXN_STRINGIFY(macro)        EXN_STRINGIFY_VALUE(macro)
#define HAL_DISPATCH_JUMP(routineName, entryOffset)                     \
    __asm__(".text\n"                                                   \
            ".globl " routineName "\n"                                  \
            routineName ":\n"                                           \
            "    movl __imp__HalDispatchTable, %eax\n"                  \
            "    jmp  *" EXN_STRINGIFY(entryOffset) "(%eax)\n")

void __fastcall ExnHalExamineMBR(PVOID deviceObject, ULONG sectorSize, ULONG mbrTypeIdentifier, PVOID *buffer);
void __fastcall ExnIoAssignDriveLetters(PVOID loaderBlock, PVOID ntDeviceName, UCHAR *ntSystemPath,
                                        PVOID ntSystemPathString);
NTSTATUS __fastcall ExnIoReadPartitionTable(PVOID deviceObject, ULONG sectorSize, BOOLEAN returnRecognizedPartitions,
                                            PVOID *partitionBuffer);
NTSTATUS __fastcall ExnIoSetPartitionInformation(PVOID deviceObject, ULONG sectorSize, ULONG partitionNumber,
                                                 ULONG partitionType);
NTSTATUS __fastcall ExnIoWritePartitionTable(PVOID deviceObject, ULONG sectorSize, ULONG sectorsPerTrack,
                                             ULONG numberOfHeads, PVOID partitionBuffer);

/* Decorated FASTCALL names: @name@<argument bytes>. */
HAL_DISPATCH_JUMP("@ExnHalExamineMBR@16",             HAL_DISPATCH_EXAMINE_MBR);
HAL_DISPATCH_JUMP("@ExnIoAssignDriveLetters@16",      HAL_DISPATCH_IO_ASSIGN_DRIVE_LETTERS);
HAL_DISPATCH_JUMP("@ExnIoReadPartitionTable@16",      HAL_DISPATCH_IO_READ_PARTITION_TABLE);
HAL_DISPATCH_JUMP("@ExnIoSetPartitionInformation@16", HAL_DISPATCH_IO_SET_PARTITION_INFO);
HAL_DISPATCH_JUMP("@ExnIoWritePartitionTable@20",     HAL_DISPATCH_IO_WRITE_PARTITION_TABLE);

/*----------------------------------------------------------------------------
 * Whether the names can be given on this kernel: a dispatch table of
 * version 1 or later, every one of the five entries set (each is checked;
 * Windows 2000's kernel fills all five before any driver runs).
 *--------------------------------------------------------------------------*/
BOOLEAN ExnPartitionRoutinesAvailable(void)
{
    const UCHAR *table = (const UCHAR *)&HalDispatchTable;
    static const ULONG kEntries[] = {
        HAL_DISPATCH_EXAMINE_MBR, HAL_DISPATCH_IO_ASSIGN_DRIVE_LETTERS, HAL_DISPATCH_IO_READ_PARTITION_TABLE,
        HAL_DISPATCH_IO_SET_PARTITION_INFO, HAL_DISPATCH_IO_WRITE_PARTITION_TABLE
    };
    ULONG index;
    if (*(const ULONG *)(table + HAL_DISPATCH_VERSION) < HAL_DISPATCH_FIRST_VERSION_WITH_THEM) return FALSE;
    for (index = 0; index < sizeof(kEntries) / sizeof(kEntries[0]); index++)
        if (*(PVOID const *)(table + kEntries[index]) == NULL) return FALSE;
    return TRUE;
}
