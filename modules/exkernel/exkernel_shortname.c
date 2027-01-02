/*============================================================================
 * exkernel_shortname.c -- Windows XP's SetFileShortNameW / A: the 8.3 name of
 *                         a file.
 *
 * WHAT WINDOWS XP DOES (kernel32 5.1.2600.5512, read with its symbols)
 * -------------------------------------------------------------------
 *   SetFileShortNameW(file, name)
 *       a console handle: ERROR_INVALID_HANDLE; no name:
 *       ERROR_INVALID_PARAMETER; otherwise the name goes to
 *       NtSetInformationFile with the class FileShortNameInformation (40), and
 *       its status is the answer. The file system does the work, and NTFS is
 *       the only one that can.
 *   SetFileShortNameA(file, name)
 *       the same with a name in the character set of the file functions
 *       (SetFileApisToANSI / ToOEM).
 *
 * ON WINDOWS 2000
 * ---------------
 * The same. Windows 2000's kernel does not know the class; ExNtos.sys answers
 * it (modules/exntos/exntos_shortname.c, which says what may be set and what
 * the errors mean).
 *============================================================================*/
#include "excore.h"

#define CONSOLE_HANDLE_MASK             0x10000003u     /* the console's handles: two low bits set */
#define CONSOLE_HANDLE                  0x00000003u
#define FILE_SHORT_NAME_INFORMATION     40
#define STATUS_INVALID_HANDLE_          ((NTSTATUS)0xC0000008)
#define ERROR_NOT_ENOUGH_MEMORY_        8u
#define ERROR_INVALID_PARAMETER_        87u
#define ERROR_INSUFFICIENT_BUFFER_      122u
#define ERROR_FILENAME_EXCED_RANGE_     206u
#define CP_ACP_                         0u
#define CP_OEMCP_                       1u
#define STATIC_NAME_CHARACTERS          262             /* Windows XP's per-thread buffer          */

typedef struct SHORT_NAME_INFORMATION {                 /* FILE_NAME_INFORMATION                   */
    ULONG FileNameLength;                               /* in bytes, without a NUL                 */
    WCHAR FileName[1];
} SHORT_NAME_INFORMATION;

typedef struct SHORT_NAME_IO_STATUS {                   /* IO_STATUS_BLOCK                         */
    NTSTATUS  Status;
    ULONG_PTR Information;
} SHORT_NAME_IO_STATUS;

__declspec(dllimport) NTSTATUS WINAPI NtSetInformationFile(HANDLE file, SHORT_NAME_IO_STATUS *ioStatus,
                                                           const void *information, ULONG length, ULONG informationClass);

__declspec(dllimport) int    WINAPI MultiByteToWideChar(UINT codePage, DWORD flags, LPCSTR text, int length,
                                                        LPWSTR wideText, int wideLength);
__declspec(dllimport) BOOL   WINAPI AreFileApisANSI(void);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);
__declspec(dllimport) VOID   WINAPI SetLastError(DWORD errorCode);
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);

BOOL WINAPI ExKernelSetFileShortNameW(HANDLE file, LPCWSTR shortName)
{
    SHORT_NAME_INFORMATION *information;
    SHORT_NAME_IO_STATUS ioStatus;
    SIZE_T length = 0, index;
    ULONG informationLength;
    NTSTATUS status;

    if (((ULONG)(ULONG_PTR)file & CONSOLE_HANDLE_MASK) == CONSOLE_HANDLE) {
        ExCoreSetLastErrorFromNtStatus(STATUS_INVALID_HANDLE_);
        return FALSE;
    }
    if (shortName == NULL) { SetLastError(ERROR_INVALID_PARAMETER_); return FALSE; }

    while (shortName[length] != 0) length++;
    informationLength = (ULONG)(sizeof(ULONG) + (length + 1) * sizeof(WCHAR));
    information = (SHORT_NAME_INFORMATION *)HeapAlloc(GetProcessHeap(), 0, informationLength);
    if (information == NULL) { SetLastError(ERROR_NOT_ENOUGH_MEMORY_); return FALSE; }
    information->FileNameLength = (ULONG)(length * sizeof(WCHAR));
    for (index = 0; index <= length; index++) information->FileName[index] = shortName[index];

    status = NtSetInformationFile(file, &ioStatus, information, informationLength, FILE_SHORT_NAME_INFORMATION);
    HeapFree(GetProcessHeap(), 0, information);
    if (status < 0) { ExCoreSetLastErrorFromNtStatus(status); return FALSE; }
    return TRUE;
}

BOOL WINAPI ExKernelSetFileShortNameA(HANDLE file, LPCSTR shortName)
{
    WCHAR wideName[STATIC_NAME_CHARACTERS];

    if (shortName == NULL) return ExKernelSetFileShortNameW(file, NULL);
    if (MultiByteToWideChar(AreFileApisANSI() ? CP_ACP_ : CP_OEMCP_, 0, shortName, -1, wideName,
                            STATIC_NAME_CHARACTERS) == 0) {
        if (GetLastError() == ERROR_INSUFFICIENT_BUFFER_) SetLastError(ERROR_FILENAME_EXCED_RANGE_);
        return FALSE;
    }
    return ExKernelSetFileShortNameW(file, wideName);
}
