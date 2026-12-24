/*===========================================================================
  exversion_private.h -- ExVersion.dll, the Windows version as Windows XP
                         reports it to the modules built for it: shared
                         declarations.

  What ExVersion does, and why, is described in exversion.c. The units:
    exversion.c          the five kernel32 functions it serves and DllEntry;
    exversion_answer.c   who is asking: how one call is to be answered;
    exversion_policy.c   the module policy (AppCompat entry "*");
    exversion_system.c   the running system's own version, for the modules
                         that must see it in a program given another;
    exversion_location.c where a module's image file lies: the system
                         directory or the side-by-side store (Windows' own
                         modules, which keep the running system's version);
    exversion_native.c   the Windows 2000 routines it builds on;
    exversion_verify.c   Windows XP's rules, as pure computation (shared with
                         ExCompat.dll and the host test);
  and ../excompat/exc_imageversion.c (shared with ExCompat.dll), which reads
  an image's product version and an AppCompat entry.

  ExVersion imports kernel32 alone, and only functions that are not among
  the five it serves: kernel32 forwards those five here, so an import of one
  of them would call ExVersion itself.
===========================================================================*/
#ifndef EXVERSION_PRIVATE_H
#define EXVERSION_PRIVATE_H

#include "excore.h"
#include "exversion_verify.h"
#include "../excompat/exc_imageversion.h"

/*---------------------------------------------------------------------------
  The ANSI version structures (Windows XP's winnt.h).
---------------------------------------------------------------------------*/
typedef struct _EXV_OSVERSIONINFOEXA {
    DWORD dwOSVersionInfoSize;
    DWORD dwMajorVersion;
    DWORD dwMinorVersion;
    DWORD dwBuildNumber;
    DWORD dwPlatformId;
    CHAR  szCSDVersion[128];
    WORD  wServicePackMajor;
    WORD  wServicePackMinor;
    WORD  wSuiteMask;
    BYTE  wProductType;
    BYTE  wReserved;
} EXV_OSVERSIONINFOEXA;

#define EXV_OSVERSIONINFOA_SIZE      148u   /* sizeof(OSVERSIONINFOA),   0x94 */
#define EXV_OSVERSIONINFOEXA_SIZE    156u   /* sizeof(OSVERSIONINFOEXA), 0x9C */

/*---------------------------------------------------------------------------
  How a call is answered (exversion_answer.c).
---------------------------------------------------------------------------*/
typedef enum _EXV_ANSWER_KIND {
    /* Windows 2000's own function, unchanged: the module asking is not one
       the policy names, in a program that sees Windows 2000. */
    ExvAnswerWindows2000,
    /* Windows XP's rules on the version this whole program was given (by
       ExCompat's AppCompat entry for it, or by ExSpoof's launch): every
       module of the program sees that version. */
    ExvAnswerProgramVersion,
    /* Windows XP's rules on the version the module policy gives the module
       asking (e.g. Windows XP SP3 for an Office 2010 module), in a program
       that sees Windows 2000. */
    ExvAnswerModulePolicy,
    /* Windows XP's rules on the running system's own version, in a program
       that was given another version, for a module that must work with the
       system it runs on: one in the system directory or the side-by-side
       store (Windows' own modules, as Windows' compatibility layers leave
       them), and the Direct3D runtime, which drives the kernel by the
       version it is told. */
    ExvAnswerRunningSystem
} EXV_ANSWER_KIND;

typedef struct _EXV_ANSWER {
    EXV_ANSWER_KIND kind;
    /* The numbers the answer gives the module asking: the policy's
       (ExvAnswerModulePolicy) or the running system's (ExvAnswerRunningSystem). */
    EXC_VERSION     givenVersion;
} EXV_ANSWER;

/* TRUE when the answer gives the module asking the numbers of givenVersion. */
static __inline BOOL ExvAnswerGivesItsVersion(const EXV_ANSWER *answer)
{
    return answer->kind == ExvAnswerModulePolicy || answer->kind == ExvAnswerRunningSystem;
}

/* Decide how to answer a version call whose return address is callerAddress. */
void ExvDecideAnswer(const void *callerAddress, EXV_ANSWER *answer);

/* The image reader for a module loaded in this process: every range is
   confirmed readable first (exversion_answer.c). */
BOOL ExvReadLoadedModule(void *readerContext, const BYTE *address, void *buffer, ULONG size);

/* The platform id this program's PEB holds, and kernel32!GetVersion's packed
   answer computed from this program's PEB (what Windows 2000's own
   GetVersion returns). */
DWORD ExvProgramPlatformId(void);
DWORD ExvProgramPackedVersion(void);

/*---------------------------------------------------------------------------
  The running system's own version (exversion_system.c).
---------------------------------------------------------------------------*/
/* The version the running system reports to a program it has not been told
   to give another: major and minor from the kernel's shared user data, the
   build from ntdll's file version, the service pack from the value the kernel
   reads at boot. FALSE when it cannot be read now (the next call tries again).
   Read once per process. */
BOOL ExvRunningSystemVersion(EXC_VERSION *version);

/*---------------------------------------------------------------------------
  Where a module's image file lies (exversion_location.c).
---------------------------------------------------------------------------*/
/* TRUE when the image mapped at `image` is a file in the system directory
   (or a folder below it) or in the side-by-side store -- the modules
   Windows' own compatibility layers leave out of the version they give a
   program. FALSE when it is elsewhere or its file name cannot be read. */
BOOL ExvImageIsWindowsComponent(const BYTE *image);

/* Find the two folders now (DllEntry; idempotent, and done at the first test
   otherwise). */
void ExvFindWindowsFolders(void);

/*---------------------------------------------------------------------------
  The module policy (exversion_policy.c).
---------------------------------------------------------------------------*/
/* The AppCompat entry "*": TRUE, with the products it names and the version
   it gives, when there is a valid one. Read once per process. */
BOOL ExvModulePolicy(EXC_PRODUCT_LIST *products, EXC_VERSION *version);

/*---------------------------------------------------------------------------
  The Windows 2000 routines (exversion_native.c).
---------------------------------------------------------------------------*/
/* kernel32's five version functions, as Windows 2000 has them. The augmented
   kernel32 keeps each at an ordinal-only alias, EXV_FIRST_ALIAS_ORDINAL + its
   index here (tools/augment_sysrepl_office.py, KERNEL32_REDIRECTS: append
   only, never reorder). */
typedef enum _EXV_NATIVE_ROUTINE {
    ExvNativeGetVersion = 0,
    ExvNativeGetVersionExA,
    ExvNativeGetVersionExW,
    ExvNativeVerifyVersionInfoA,
    ExvNativeVerifyVersionInfoW,
    ExvNativeRoutineCount
} EXV_NATIVE_ROUTINE;

#define EXV_FIRST_ALIAS_ORDINAL  1132

/* NT native types the ntdll routines below take. */
typedef struct _EXV_UNICODE_STRING {
    USHORT Length;               /* bytes, without a terminator */
    USHORT MaximumLength;        /* bytes of Buffer             */
    PWSTR  Buffer;
} EXV_UNICODE_STRING;

typedef struct _EXV_ANSI_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PSTR   Buffer;
} EXV_ANSI_STRING;

typedef struct _EXV_OBJECT_ATTRIBUTES {
    ULONG               Length;
    HANDLE              RootDirectory;
    EXV_UNICODE_STRING *ObjectName;
    ULONG               Attributes;
    PVOID               SecurityDescriptor;
    PVOID               SecurityQualityOfService;
} EXV_OBJECT_ATTRIBUTES;

/* The ntdll routines ExVersion calls (all exported by Windows 2000's ntdll). */
typedef struct _EXV_NTDLL_ROUTINES {
    NTSTATUS (WINAPI *RtlGetVersion)(EXV_OSVERSIONINFOEXW *version);
    VOID     (WINAPI *RtlInitUnicodeString)(EXV_UNICODE_STRING *destination, PCWSTR source);
    NTSTATUS (WINAPI *RtlUnicodeStringToAnsiString)(EXV_ANSI_STRING *destination,
                                                    EXV_UNICODE_STRING *source, BOOLEAN allocate);
    NTSTATUS (WINAPI *NtOpenKey)(HANDLE *key, ULONG desiredAccess, EXV_OBJECT_ATTRIBUTES *attributes);
    NTSTATUS (WINAPI *NtQueryValueKey)(HANDLE key, EXV_UNICODE_STRING *valueName, ULONG informationClass,
                                       PVOID information, ULONG length, ULONG *resultLength);
    NTSTATUS (WINAPI *NtClose)(HANDLE handle);
    /* the name of the file a region of the address space is a view of
       (information class MemorySectionName), and the case-insensitive prefix
       test Windows' shim engine uses on module paths */
    NTSTATUS (WINAPI *NtQueryVirtualMemory)(HANDLE process, PVOID baseAddress, ULONG informationClass,
                                            PVOID information, SIZE_T length, SIZE_T *returnLength);
    BOOLEAN  (WINAPI *RtlPrefixUnicodeString)(const EXV_UNICODE_STRING *prefix, const EXV_UNICODE_STRING *string,
                                              BOOLEAN caseInsensitive);
} EXV_NTDLL_ROUTINES;

/* Look the routines up (idempotent; DllEntry does it first). */
void ExvResolveNativeRoutines(void);

/* KEY_VALUE_PARTIAL_INFORMATION: a fixed header, then the value's bytes. */
typedef struct _EXV_KEY_VALUE_PARTIAL_INFORMATION {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataLength;
    UCHAR Data[1];
} EXV_KEY_VALUE_PARTIAL_INFORMATION;

#define EXV_REG_SZ         1u
#define EXV_REG_EXPAND_SZ  2u
#define EXV_REG_DWORD      4u

/* What reading one registry value found. */
typedef enum _EXV_REGISTRY_READING {
    ExvRegistryNotRead,     /* the registry could not be asked (an impersonating
                               thread that may not read the key): keep nothing */
    ExvRegistryAbsent,      /* no such key or value, or a value longer than the
                               caller's buffer                                  */
    ExvRegistryFound        /* the value is in the caller's buffer              */
} EXV_REGISTRY_READING;

/* Read the value `valueName` of the key at the NT path `keyPath` (e.g.
   "\\Registry\\Machine\\SOFTWARE\\...") into `value`, a buffer of
   `valueBytes` bytes, with ntdll's routines (exversion_native.c). */
EXV_REGISTRY_READING ExvReadRegistryValue(const WCHAR *keyPath, const WCHAR *valueName,
                                          EXV_KEY_VALUE_PARTIAL_INFORMATION *value, ULONG valueBytes);

/* The Windows 2000 version function, or NULL when this kernel32 has neither
   the alias nor an unforwarded export (the caller then fails with
   ERROR_PROC_NOT_FOUND; GetVersion, which cannot fail, computes the same
   answer itself). */
void *ExvNative(EXV_NATIVE_ROUTINE routine);

/* The ntdll routines (a member is NULL when ntdll lacks it). */
const EXV_NTDLL_ROUTINES *ExvNtdll(void);

#define EXV_ERROR_PROC_NOT_FOUND  127u

#endif /* EXVERSION_PRIVATE_H */
