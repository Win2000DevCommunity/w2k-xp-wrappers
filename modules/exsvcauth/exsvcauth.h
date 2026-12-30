/*============================================================================
 * exsvcauth.h -- interface definitions for ExW2kSvc, the Windows 2000 LSA
 *                authentication package that logs on the XP service accounts
 *                LocalService (S-1-5-19) and NetworkService (S-1-5-20).
 *
 * An LSA authentication package is a DLL that lsass loads at boot (listed under
 * HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Authentication Packages) and calls
 * through a fixed set of exported entry points. When a trusted caller invokes
 * LsaLogonUser targeting this package, LSA calls LsaApLogonUser here; the
 * package establishes the account's logon session and returns the token
 * contents, and LSA (which holds SeCreateTokenPrivilege) mints the token.
 *
 * Windows 2000's LSA has no built-in knowledge of LocalService / NetworkService,
 * so this package supplies it. Because the code runs inside lsass -- where a
 * fault or leak takes down the whole machine -- it is written defensively:
 * every pointer and length is validated, every allocation is matched by a
 * cleanup on every error path, and it makes no call that re-enters LSA (no
 * LookupPrivilegeValue / policy LPC); the token is built entirely from fixed,
 * well-known SIDs and privilege LUIDs, which are also identical on every
 * language of Windows.
 *
 * These structures mirror the Windows SDK (ntsecpkg.h / winnt.h) layouts the
 * real LSA uses; only the field layout matters for the ABI, so local names are
 * used to avoid clashing with excore's base types.
 *============================================================================*/
#ifndef EXSVCAUTH_H
#define EXSVCAUTH_H

#include "excore.h"

typedef PVOID PSID;
typedef PVOID PACL;

/* NTSTATUS values used across the package (ntstatus.h). */
#define EXS_STATUS_SUCCESS               ((NTSTATUS)0x00000000)
#define EXS_STATUS_UNSUCCESSFUL          ((NTSTATUS)0xC0000001)
#define EXS_STATUS_NOT_SUPPORTED         ((NTSTATUS)0xC00000BB)
#define EXS_STATUS_INVALID_PARAMETER     ((NTSTATUS)0xC000000D)
#define EXS_STATUS_NO_MEMORY             ((NTSTATUS)0xC0000017)
#define EXS_STATUS_NO_SUCH_USER          ((NTSTATUS)0xC0000064)
#define EXS_STATUS_LOGON_SESSION_EXISTS  ((NTSTATUS)0xC00000EE)

/* RTL_CRITICAL_SECTION of a 32-bit process. */
typedef struct _EXS_CRITICAL_SECTION { DWORD Opaque[6]; } EXS_CRITICAL_SECTION;

/* NTSTATUS success test. NTSTATUS is signed; error/warning codes set the high
   bit, so a signed ">= 0" distinguishes success/informational from failure. */
#define EXS_NT_SUCCESS(s)  (((LONG)(s)) >= 0)

/*---------------------------------------------------------------------------
  Core NT types (layout-compatible with the SDK).
---------------------------------------------------------------------------*/
typedef struct _EXS_LUID { ULONG LowPart; LONG HighPart; } EXS_LUID;
typedef struct _EXS_LARGE_INTEGER { ULONG LowPart; LONG HighPart; } EXS_LARGE_INTEGER;

typedef struct _EXS_LSA_STRING {       /* LSA_STRING: a counted ANSI string  */
    USHORT Length;
    USHORT MaximumLength;
    CHAR  *Buffer;
} EXS_LSA_STRING;

typedef struct _EXS_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} EXS_UNICODE_STRING;

typedef struct _EXS_SID_AND_ATTRIBUTES { PSID    Sid;  DWORD Attributes; } EXS_SID_AND_ATTRIBUTES;
typedef struct _EXS_LUID_AND_ATTRIBUTES { EXS_LUID Luid; DWORD Attributes; } EXS_LUID_AND_ATTRIBUTES;

typedef struct _EXS_TOKEN_USER          { EXS_SID_AND_ATTRIBUTES User; } EXS_TOKEN_USER;
typedef struct _EXS_TOKEN_GROUPS        { DWORD GroupCount;     EXS_SID_AND_ATTRIBUTES  Groups[1];     } EXS_TOKEN_GROUPS;
typedef struct _EXS_TOKEN_PRIVILEGES    { DWORD PrivilegeCount; EXS_LUID_AND_ATTRIBUTES Privileges[1]; } EXS_TOKEN_PRIVILEGES;
typedef struct _EXS_TOKEN_PRIMARY_GROUP { PSID PrimaryGroup; } EXS_TOKEN_PRIMARY_GROUP;
typedef struct _EXS_TOKEN_OWNER         { PSID Owner;        } EXS_TOKEN_OWNER;
typedef struct _EXS_TOKEN_DEFAULT_DACL  { PACL DefaultDacl;  } EXS_TOKEN_DEFAULT_DACL;

/* LSA_TOKEN_INFORMATION_V1: the token contents LsaApLogonUser hands back. */
typedef struct _EXS_LSA_TOKEN_INFORMATION_V1 {
    EXS_LARGE_INTEGER        ExpirationTime;
    EXS_TOKEN_USER           User;
    EXS_TOKEN_GROUPS        *Groups;
    EXS_TOKEN_PRIMARY_GROUP  PrimaryGroup;
    EXS_TOKEN_PRIVILEGES    *Privileges;
    EXS_TOKEN_OWNER          Owner;
    EXS_TOKEN_DEFAULT_DACL   DefaultDacl;
} EXS_LSA_TOKEN_INFORMATION_V1;

/* TOKEN_SOURCE: who has made a token, and NtCreateToken, with which it is made (ntdll.dll). */
typedef struct _EXS_TOKEN_SOURCE { CHAR SourceName[8]; EXS_LUID SourceIdentifier; } EXS_TOKEN_SOURCE;
typedef NTSTATUS (WINAPI *PEXS_NT_CREATE_TOKEN)(HANDLE *Token, ULONG DesiredAccess, PVOID ObjectAttributes, ULONG TokenType,
                                                EXS_LUID *LogonId, EXS_LARGE_INTEGER *ExpirationTime, EXS_TOKEN_USER *User,
                                                EXS_TOKEN_GROUPS *Groups, EXS_TOKEN_PRIVILEGES *Privileges, EXS_TOKEN_OWNER *Owner,
                                                EXS_TOKEN_PRIMARY_GROUP *PrimaryGroup, EXS_TOKEN_DEFAULT_DACL *DefaultDacl,
                                                EXS_TOKEN_SOURCE *Source);
#define EXS_TOKEN_QUERY              0x0008u
#define EXS_TOKEN_PRIMARY            1u

/* LSA_TOKEN_INFORMATION_TYPE. */
#define EXS_LsaTokenInformationNull  0
#define EXS_LsaTokenInformationV1    1

/* SECURITY_LOGON_TYPE value for service logons. */
#define EXS_SERVICE_LOGON            5

/*---------------------------------------------------------------------------
  LSA_DISPATCH_TABLE. Only CreateLogonSession / DeleteLogonSession /
  AllocateLsaHeap / FreeLsaHeap are called here; the remaining slots are kept
  (as opaque pointers) purely so the three used slots sit at the correct ABI
  offsets within the table LSA passes.
---------------------------------------------------------------------------*/
typedef NTSTATUS (WINAPI *PEXS_CREATE_LOGON_SESSION)(EXS_LUID *LogonId);
typedef NTSTATUS (WINAPI *PEXS_DELETE_LOGON_SESSION)(EXS_LUID *LogonId);
typedef PVOID    (WINAPI *PEXS_ALLOCATE_LSA_HEAP)(ULONG Length);
typedef VOID     (WINAPI *PEXS_FREE_LSA_HEAP)(PVOID Base);

/* The three client-buffer calls let a package hand data back to the logon caller
   in ITS address space. AllocateClientBuffer reserves memory inside the client
   process and returns that client-space pointer; CopyToClientBuffer fills it from
   an LSA-side buffer; FreeClientBuffer releases it. The logon profile we return
   must live in the client (the SCM reads it directly), so these are required. */
typedef NTSTATUS (WINAPI *PEXS_ALLOCATE_CLIENT_BUFFER)(PVOID ClientRequest, ULONG LengthRequired, PVOID *ClientBaseAddress);
typedef NTSTATUS (WINAPI *PEXS_FREE_CLIENT_BUFFER)(PVOID ClientRequest, PVOID ClientBaseAddress);
typedef NTSTATUS (WINAPI *PEXS_COPY_TO_CLIENT_BUFFER)(PVOID ClientRequest, ULONG Length, PVOID ClientBaseAddress, PVOID BufferToCopy);

typedef struct _EXS_LSA_DISPATCH_TABLE {
    PEXS_CREATE_LOGON_SESSION    CreateLogonSession;   /* [0] */
    PEXS_DELETE_LOGON_SESSION    DeleteLogonSession;   /* [1] */
    PVOID                        AddCredential;        /* [2] */
    PVOID                        GetCredentials;       /* [3] */
    PVOID                        DeleteCredential;     /* [4] */
    PEXS_ALLOCATE_LSA_HEAP       AllocateLsaHeap;      /* [5] */
    PEXS_FREE_LSA_HEAP           FreeLsaHeap;          /* [6] */
    PEXS_ALLOCATE_CLIENT_BUFFER  AllocateClientBuffer; /* [7] */
    PEXS_FREE_CLIENT_BUFFER      FreeClientBuffer;     /* [8] */
    PEXS_COPY_TO_CLIENT_BUFFER   CopyToClientBuffer;   /* [9] */
    PVOID                        CopyFromClientBuffer; /* [10] */
} EXS_LSA_DISPATCH_TABLE;

/*---------------------------------------------------------------------------
  MSV1_0_INTERACTIVE_PROFILE (ntsecapi.h) -- the logon profile MSV1_0 returns to
  the caller of LsaLogonUser. The Service Control Manager copies the path strings
  (ProfilePath at offset 0x50, etc.) straight out of this structure after a
  service logon, so the package must return a valid, non-NULL profile in the
  client's address space; a NULL ProfileBuffer makes the SCM dereference null and
  crash (taking the whole machine down, since services.exe is a critical process).
  For a built-in service account there is no roaming profile or logon script, so
  every embedded string is empty (Length 0, Buffer NULL) and the SCM's copy reads
  a zero length and copies nothing. The field offsets below match the native
  layout exactly (every 8-byte member already falls on an 8-byte boundary).
---------------------------------------------------------------------------*/
#define EXS_MSV1_0_INTERACTIVE_PROFILE_TYPE  2u   /* MsV1_0InteractiveProfile */

typedef struct _EXS_MSV1_0_INTERACTIVE_PROFILE {
    ULONG              MessageType;          /* 0x00 MsV1_0InteractiveProfile   */
    USHORT             LogonCount;           /* 0x04                            */
    USHORT             BadPasswordCount;     /* 0x06                            */
    EXS_LARGE_INTEGER  LogonTime;            /* 0x08                            */
    EXS_LARGE_INTEGER  LogoffTime;           /* 0x10                            */
    EXS_LARGE_INTEGER  KickOffTime;          /* 0x18                            */
    EXS_LARGE_INTEGER  PasswordLastSet;      /* 0x20                            */
    EXS_LARGE_INTEGER  PasswordCanChange;    /* 0x28                            */
    EXS_LARGE_INTEGER  PasswordMustChange;   /* 0x30                            */
    EXS_UNICODE_STRING LogonScript;          /* 0x38                            */
    EXS_UNICODE_STRING HomeDirectory;        /* 0x40                            */
    EXS_UNICODE_STRING FullName;             /* 0x48                            */
    EXS_UNICODE_STRING ProfilePath;          /* 0x50  (the field the SCM copies) */
    EXS_UNICODE_STRING HomeDirectoryDrive;   /* 0x58                            */
    EXS_UNICODE_STRING LogonServer;          /* 0x60                            */
    ULONG              UserFlags;            /* 0x68                            */
} EXS_MSV1_0_INTERACTIVE_PROFILE;            /* 0x6C total                      */

/*---------------------------------------------------------------------------
  The authentication information a caller passes to LsaLogonUser for this
  package: a tagged selector naming which built-in service account to log on.
  (A fixed binary record, not a localized name, so it is language-neutral.)
---------------------------------------------------------------------------*/
#define EXS_LOGON_INFO_SIGNATURE  0x53564341u    /* 'SVCA' */
#define EXS_ACCOUNT_LOCALSERVICE    1
#define EXS_ACCOUNT_NETWORKSERVICE  2

typedef struct _EXS_LOGON_INFO {
    ULONG Signature;        /* EXS_LOGON_INFO_SIGNATURE                       */
    ULONG WhichAccount;     /* EXS_ACCOUNT_LOCALSERVICE / NETWORKSERVICE      */
} EXS_LOGON_INFO;

/* The name this package registers under (for LsaLookupAuthenticationPackage). */
#define EXS_PACKAGE_NAME  "ExW2kServiceAuthentication"

#endif /* EXSVCAUTH_H */
