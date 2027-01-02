/*===========================================================================
  exntdll_native.h -- the native types and system services ExNtdll's newer
                      files share: counted strings, object attributes, and
                      Windows 2000's own services for files and keys.

  ExNtdll imports nothing of ntdll.dll by name (ntdll.dll forwards some of its
  names here, and the two would load each other); it takes each routine with
  ExCoreGetNtRoutine, which remembers what it found.
===========================================================================*/
#ifndef EXWRAPPER_EXNTDLL_NATIVE_H
#define EXWRAPPER_EXNTDLL_NATIVE_H

#include "excore.h"

typedef struct NATIVE_STRING {              /* UNICODE_STRING                     */
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} NATIVE_STRING;

typedef struct NATIVE_OBJECT_ATTRIBUTES {   /* OBJECT_ATTRIBUTES                  */
    ULONG          Length;
    HANDLE         RootDirectory;
    NATIVE_STRING *ObjectName;
    ULONG          Attributes;
    PVOID          SecurityDescriptor;
    PVOID          SecurityQualityOfService;
} NATIVE_OBJECT_ATTRIBUTES;

typedef struct NATIVE_IO_STATUS {           /* IO_STATUS_BLOCK                    */
    NTSTATUS  Status;
    ULONG_PTR Information;
} NATIVE_IO_STATUS;

#define OBJ_CASE_INSENSITIVE_           0x00000040UL
#define OBJ_OPENIF_                     0x00000080UL

#define FILE_SYNCHRONOUS_IO_NONALERT_   0x00000020UL

#define STATUS_INVALID_PARAMETER_       ((NTSTATUS)0xC000000D)
#define STATUS_BUFFER_TOO_SMALL_        ((NTSTATUS)0xC0000023)
#define STATUS_REVISION_MISMATCH_       ((NTSTATUS)0xC0000059)

typedef NTSTATUS (WINAPI *PFN_NtOpenFile)(HANDLE *file, ULONG desiredAccess, NATIVE_OBJECT_ATTRIBUTES *attributes,
                                          NATIVE_IO_STATUS *ioStatus, ULONG shareAccess, ULONG openOptions);
typedef NTSTATUS (WINAPI *PFN_NtCreateFile)(HANDLE *file, ULONG desiredAccess, NATIVE_OBJECT_ATTRIBUTES *attributes,
                                            NATIVE_IO_STATUS *ioStatus, LONGLONG *allocationSize, ULONG fileAttributes,
                                            ULONG shareAccess, ULONG createDisposition, ULONG createOptions,
                                            PVOID extendedAttributes, ULONG extendedAttributesLength);
typedef NTSTATUS (WINAPI *PFN_NtReadFile)(HANDLE file, HANDLE event, PVOID apcRoutine, PVOID apcContext,
                                          NATIVE_IO_STATUS *ioStatus, PVOID buffer, ULONG length, LONGLONG *byteOffset,
                                          ULONG *key);
typedef NTSTATUS (WINAPI *PFN_NtWriteFile)(HANDLE file, HANDLE event, PVOID apcRoutine, PVOID apcContext,
                                           NATIVE_IO_STATUS *ioStatus, const void *buffer, ULONG length,
                                           LONGLONG *byteOffset, ULONG *key);
typedef NTSTATUS (WINAPI *PFN_NtFlushBuffersFile)(HANDLE file, NATIVE_IO_STATUS *ioStatus);
typedef NTSTATUS (WINAPI *PFN_NtFsControlFile)(HANDLE file, HANDLE event, PVOID apcRoutine, PVOID apcContext,
                                               NATIVE_IO_STATUS *ioStatus, ULONG fsControlCode, const void *input,
                                               ULONG inputLength, PVOID output, ULONG outputLength);
typedef NTSTATUS (WINAPI *PFN_NtDeviceIoControlFile)(HANDLE file, HANDLE event, PVOID apcRoutine, PVOID apcContext,
                                                     NATIVE_IO_STATUS *ioStatus, ULONG ioControlCode, const void *input,
                                                     ULONG inputLength, PVOID output, ULONG outputLength);
typedef NTSTATUS (WINAPI *PFN_NtClose)(HANDLE handle);

#endif /* EXWRAPPER_EXNTDLL_NATIVE_H */
