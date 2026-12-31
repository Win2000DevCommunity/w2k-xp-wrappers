/*===========================================================================
  exadvapi_lsalookup.h -- the LSA's name lookups: what the files of ExAdvapi
                          that answer them share.

      exadvapi_sid.c            LsaLookupNames, LsaLookupSids and the
                                LookupAccount functions: Windows 2000's own
                                answers with the service accounts filled in
      exadvapi_lookupnames.c    LsaLookupNames2, which Windows XP added
===========================================================================*/
#ifndef EXWRAPPER_EXADVAPI_LSALOOKUP_H
#define EXWRAPPER_EXADVAPI_LSALOOKUP_H

#include "excore.h"

typedef PVOID PSID;

/* --- LSA policy lookup structures (ntsecapi.h layout) ------------------- */
typedef struct _EX_LSA_UNICODE_STRING {
    USHORT Length;          /* bytes, excluding any terminator          */
    USHORT MaximumLength;   /* bytes of the Buffer allocation            */
    WCHAR *Buffer;
} EX_LSA_UNICODE_STRING;

typedef struct _EX_LSA_TRUST_INFORMATION {
    EX_LSA_UNICODE_STRING Name;   /* domain name ("NT AUTHORITY")        */
    PSID                  Sid;    /* domain SID (S-1-5 for NT AUTHORITY) */
} EX_LSA_TRUST_INFORMATION;

typedef struct _EX_LSA_REFERENCED_DOMAIN_LIST {
    ULONG                     Entries;
    EX_LSA_TRUST_INFORMATION *Domains;
} EX_LSA_REFERENCED_DOMAIN_LIST;

typedef PVOID EX_LSA_HANDLE;

/* SID_NAME_USE */
#define EX_SidTypeWellKnownGroup     5
#define EX_SidTypeDeletedAccount     6
#define EX_SidTypeInvalid            7
#define EX_SidTypeUnknown            8

/* NTSTATUS results these functions return (ntstatus.h). */
#define EX_STATUS_SUCCESS            ((NTSTATUS)0x00000000L)
#define EX_STATUS_SOME_NOT_MAPPED    ((NTSTATUS)0x00000107L)   /* warning (>= 0) */
#define EX_STATUS_NONE_MAPPED        ((NTSTATUS)0xC0000073L)   /* error   (< 0)  */
#define EX_STATUS_NO_MEMORY          ((NTSTATUS)0xC0000017L)
#define EX_STATUS_PROCEDURE_NOT_FOUND ((NTSTATUS)0xC000007AL)

/* An entry the LSA resolved: anything but SidTypeInvalid / SidTypeUnknown. */
static __inline BOOL ExUseIsMapped(DWORD use) { return use != EX_SidTypeInvalid && use != EX_SidTypeUnknown; }

/* The service accounts, which Windows 2000's LSA does not know: 19 for a name of
   LocalService, 20 for one of NetworkService -- their relative identifiers under
   S-1-5 --, 0 for any other name (exadvapi_sid.c). */
ULONG ExLsaNameKind(const EX_LSA_UNICODE_STRING *name);

/* `genuine` with the domain "NT AUTHORITY" (S-1-5) in it: the list itself when it
   has that domain, or else a new block that LsaFreeMemory releases; then
   `genuine` is still the caller's. NULL without memory. */
EX_LSA_REFERENCED_DOMAIN_LIST *ExMergeNtAuthorityDomain(EX_LSA_REFERENCED_DOMAIN_LIST *genuine, LONG *ntAuthorityIndex);

#endif /* EXWRAPPER_EXADVAPI_LSALOOKUP_H */
