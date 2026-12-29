/*===========================================================================
  xpcontrolcodestest.h -- what the parts of XPCODES.EXE share: the control
                          codes and their structures, the report's lines, and
                          the checks every kind of device goes through
                          (xpcontrolcodestest.c).
===========================================================================*/
#ifndef XPCONTROLCODESTEST_H
#define XPCONTROLCODESTEST_H
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI ReadFile(HANDLE, LPVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) DWORD   WINAPI SetFilePointer(HANDLE, LONG, LONG *, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI DeviceIoControl(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(VOID);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) DWORD   WINAPI GetLogicalDrives(VOID);
__declspec(dllimport) UINT    WINAPI GetDriveTypeW(LPCWSTR);
__declspec(dllimport) UINT    WINAPI SetErrorMode(UINT);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(VOID);
__declspec(dllimport) DWORD   WINAPI GetVersion(VOID);
#define IS_WINDOWS_XP()             ((WORD)GetVersion() == 0x0105)

#define INVALID_HANDLE_VALUE_       ((HANDLE)(LONG_PTR)-1)
#define GENERIC_READ_               0x80000000UL
#define GENERIC_WRITE_              0x40000000UL
#define SHARE_READ_WRITE_           3UL
#define OPEN_EXISTING_              3UL
#define DRIVE_FIXED_                3u
#define ERROR_GEN_FAILURE_          31UL
#define ERROR_BAD_LENGTH_           24UL
#define ERROR_NOT_SUPPORTED_        50UL
#define ERROR_INVALID_PARAMETER_    87UL
#define ERROR_INSUFFICIENT_BUFFER_  122UL
#define ERROR_INVALID_FUNCTION_     1UL
#define ERROR_FILE_NOT_FOUND_       2UL
#define ERROR_ACCESS_DENIED_        5UL
#define ERROR_INVALID_HANDLE_       6UL
#define ERROR_MORE_DATA_            234UL

/*---------------------------------------------------------------------------
  The control codes and their structures (winioctl.h).
---------------------------------------------------------------------------*/
#define DISK_GET_DRIVE_GEOMETRY         0x00070000UL
#define DISK_GET_DRIVE_GEOMETRY_EX      0x000700A0UL
#define DISK_GET_PARTITION_INFO         0x00074004UL
#define DISK_GET_PARTITION_INFO_EX      0x00070048UL
#define DISK_SET_PARTITION_INFO_EX      0x0007C04CUL
#define DISK_GET_DRIVE_LAYOUT           0x0007400CUL
#define DISK_SET_DRIVE_LAYOUT           0x0007C010UL
#define DISK_GET_DRIVE_LAYOUT_EX        0x00070050UL
#define DISK_SET_DRIVE_LAYOUT_EX        0x0007C054UL
#define DISK_CREATE_DISK                0x0007C058UL
#define DISK_DELETE_DRIVE_LAYOUT        0x0007C100UL
#define DISK_GET_LENGTH_INFO            0x0007405CUL
#define DISK_UPDATE_PROPERTIES          0x00070140UL
#define DISK_GET_WRITE_CACHE_STATE      0x000740DCUL
#define DISK_PERFORMANCE_OFF            0x00070060UL
#define PARTMGR_QUERY_DISK_SIGNATURE    0x00704008UL
#define PARTMGR_CHECK_UNCLAIMED         0x0070C000UL
#define STORAGE_QUERY_PROPERTY          0x002D1400UL
#define STORAGE_GET_HOTPLUG_INFO        0x002D0C14UL
#define STORAGE_SET_HOTPLUG_INFO        0x002DCC18UL
#define VOLUME_GET_DISK_EXTENTS         0x00560000UL
#define VOLUME_IS_PARTITION             0x00560028UL
#define MOUNTDEV_QUERY_STABLE_GUID      0x004D0018UL

typedef struct { LONGLONG Cylinders; DWORD MediaType, TracksPerCylinder, SectorsPerTrack, BytesPerSector; } GEOMETRY;
typedef struct {
    GEOMETRY Geometry; LONGLONG DiskSize;
    DWORD PartitionInfoSize, PartitionStyle, Signature, CheckSum, Reserved[2];
    DWORD DetectionInfoSize, DetectionType; BYTE Detection[0x30];
} GEOMETRY_EX;
typedef struct { LONGLONG Start, Length; DWORD HiddenSectors, Number; BYTE Type, Boot, Recognized, Rewrite; } PARTITION;
typedef struct { DWORD Count, Signature; PARTITION Entry[128]; } LAYOUT;
/* PARTITION_INFORMATION_EX, whose union stands at 0x20 */
typedef struct { DWORD Style, Pad; LONGLONG Start, Length; DWORD Number; BYTE Rewrite, Pad2[3]; BYTE Type, Boot, Recognized, Pad3;
                 DWORD HiddenSectors; BYTE Rest[0x68]; } PARTITION_EX;
typedef struct { DWORD Style, Count, Signature; BYTE Rest[0x24]; PARTITION_EX Entry[128]; } LAYOUT_EX;
typedef struct { DWORD Size; BYTE MediaRemovable, MediaHotplug, DeviceHotplug, WriteCacheEnableOverride; } HOTPLUG;
typedef char AssertGeometryExSize[sizeof(GEOMETRY_EX) == 0x70 ? 1 : -1];
typedef char AssertPartitionExSize[sizeof(PARTITION_EX) == 0x90 ? 1 : -1];
typedef char AssertLayoutExHeader[sizeof(LAYOUT_EX) == 0x30 + 128 * 0x90 ? 1 : -1];
#define LAYOUT_BYTES(count)     (8u + (count) * sizeof(PARTITION))
#define LAYOUT_EX_BYTES(count)  (0x30u + (count) * sizeof(PARTITION_EX))

/*---------------------------------------------------------------------------
  The ATA pass-through (ntddscsi.h: ATA_PASS_THROUGH_EX, _DIRECT).
---------------------------------------------------------------------------*/
#define ATA_PASS_THROUGH                0x0004D02CUL
#define ATA_PASS_THROUGH_DIRECT         0x0004D030UL
#define FLAG_DRDY_REQUIRED              0x01
#define FLAG_DATA_IN                    0x02
#define FLAG_DATA_OUT                   0x04
#define FLAG_48BIT                      0x08
#define FLAG_USE_DMA                    0x10
/* The registers, in the order of the structure's fields. */
enum { FEATURES, COUNT, LBA_LOW, LBA_MID, LBA_HIGH, DRIVE, COMMAND, REGISTERS };
enum { ERROR_REGISTER = FEATURES, STATUS = COMMAND };
#define LBA_ADDRESSES                   0x40            /* in DRIVE                            */

typedef struct {
    WORD Length, Flags; BYTE PathId, TargetId, Lun, Reserved; DWORD DataLength, TimeOut, Reserved2, DataPlace; BYTE Previous[8], Current[8];
} PASS_THROUGH;
typedef char AssertPassThroughSize[sizeof(PASS_THROUGH) == 0x28 ? 1 : -1];

/*---------------------------------------------------------------------------
  The report: one line for a check, whose outcome is returned.
---------------------------------------------------------------------------*/
extern const char *g_prefix;                    /* which device the checks are about */
BOOL Check(BOOL passed, const char *check, DWORD value);
BOOL Same(const char *check, DWORD value, DWORD expected);
void Info(const char *what, DWORD value);
void Data(const char *what, const void *bytes, DWORD count);
void ShowText(const char *what, const WCHAR *text, DWORD characters);

/*---------------------------------------------------------------------------
  Helpers.
---------------------------------------------------------------------------*/
void *memcpy(void *target, const void *source, unsigned int bytes);
void *memset(void *target, int value, unsigned int bytes);
BOOL  SameBytes(const void *first, const void *second, DWORD bytes);
ULONG Length(const WCHAR *text);
void  Append(WCHAR *text, const WCHAR *more);
void  AppendNumber(WCHAR *text, DWORD number);
/* What stands behind a switch on the command line, or NULL. */
const WCHAR *SwitchValue(const WCHAR *name);
/* A request; its Win32 error, 0 when it worked. */
DWORD  Ask(HANDLE device, DWORD code, const void *input, DWORD inputLength, void *output, DWORD outputLength, DWORD *returned);
HANDLE OpenDisk(DWORD number, DWORD access);
/* Too little room by one byte, and none. */
void   CheckTooSmall(HANDLE device, const char *check, DWORD code, DWORD neededLength, DWORD expectedError);
/* A disk's first sector, read from the disk itself. */
extern BYTE g_sector[4096];
BOOL   ReadFirstSector(HANDLE disk, DWORD bytes);
DWORD  FirstSectorCheckSum(void);

/*---------------------------------------------------------------------------
  The parts.
---------------------------------------------------------------------------*/
extern GEOMETRY_EX g_geometry;                  /* the last answers */
extern LAYOUT      g_layout;
extern LAYOUT_EX   g_layoutEx;
void TestLengthAndPartition(HANDLE device, LONGLONG *length);
void TestGeometry(HANDLE device);
/* xpcontrolcodestest_write.c: a disk nobody needs */
extern DWORD g_disk;
BOOL IsScratchDisk(HANDLE disk);
void SetEntry(PARTITION_EX *entry, LONGLONG start, LONGLONG length, BYTE type, DWORD hiddenSectors);
void TestWriting(DWORD number);
/* xpcontrolcodestest_dynamic.c: the volumes on dynamic disks; `mayFill`: a pattern over
   those without a file system */
void TestDynamicVolumes(BOOL mayFill);
BOOL IsDynamicVolume(const WCHAR *dosName, WCHAR *device, DWORD deviceCharacters);
HANDLE OpenDynamicVolume(DWORD number);
BOOL IsDynamicVolumeRight(HANDLE volume);
/* xpcontrolcodestest_cdrom.c: the first CD-ROM drive, with a data disc in it */
void TestCdRom(void);
HANDLE OpenCdRomItself(void);                   /* past any file system */
/* xpcontrolcodestest_usb.c: every USB hub */
void TestUsb(void);
/* xpcontrolcodestest_security.c: the security support driver */
void TestSecurityDriver(void);
/* xpcontrolcodestest_network.c: the IP driver */
void TestNetwork(void);
/* xpcontrolcodestest_mount.c; without a scratch disk (0) only the requests' rules */
void TestMounting(DWORD number);
void TestAppearing(DWORD number);
/* xpcontrolcodestest_ata.c; without a scratch disk (0) nothing is written */
void TestAta(DWORD number);
/* xpcontrolcodestest_stress.c: every kind of code at once, for some seconds */
void TestStress(DWORD seconds);

#endif
