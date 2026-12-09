/*===========================================================================
  exversion_private.h -- ExVersion.dll, the Windows version as Windows XP
                         reports it to the modules built for it: shared
                         declarations.

  What ExVersion does, and why, is described in exversion.c. The units:
    exversion.c          the five kernel32 functions it serves and DllEntry;
    exversion_answer.c   who is asking: how one call is to be answered;
    exversion_policy.c   the module policy (AppCompat entry "*");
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
    ExvAnswerModulePolicy
} EXV_ANSWER_KIND;

typedef struct _EXV_ANSWER {
    EXV_ANSWER_KIND kind;
    EXC_VERSION     policyVersion;    /* ExvAnswerModulePolicy only */
} EXV_ANSWER;

/* Decide how to answer a version call whose return address is callerAddress. */
void ExvDecideAnswer(const void *callerAddress, EXV_ANSWER *answer);

/* The platform id this program's PEB holds, and kernel32!GetVersion's packed
   answer computed from this program's PEB (what Windows 2000's own
   GetVersion returns). */
DWORD ExvProgramPlatformId(void);
DWORD ExvProgramPackedVersion(void);

/*---------------------------------------------------------------------------
  The module policy (exversion_policy.c).
---------------------------------------------------------------------------*/
/* The AppCompat entry "*": TRUE, with the product it names and the version
   it gives, when there is a valid one. Read once per process. */
BOOL ExvModulePolicy(ULONG *productMajor, EXC_VERSION *version);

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
} EXV_NTDLL_ROUTINES;

/* Look the routines up (idempotent; DllEntry does it first). */
void ExvResolveNativeRoutines(void);

/* The Windows 2000 version function, or NULL when this kernel32 has neither
   the alias nor an unforwarded export (the caller then fails with
   ERROR_PROC_NOT_FOUND; GetVersion, which cannot fail, computes the same
   answer itself). */
void *ExvNative(EXV_NATIVE_ROUTINE routine);

/* The ntdll routines (a member is NULL when ntdll lacks it). */
const EXV_NTDLL_ROUTINES *ExvNtdll(void);

#define EXV_ERROR_PROC_NOT_FOUND  127u

#endif /* EXVERSION_PRIVATE_H */
