/*===========================================================================
  exads_private.h -- ExAds.dll, the activeds.dll extension module of
  ExWrapper: Windows XP's conversions between a binary security descriptor
  and ADSI's security-descriptor object.

  WHAT IS MISSING ON WINDOWS 2000
  Windows XP's Active Directory Service Interfaces (activeds.dll 5.1.2600)
  export two functions Windows 2000's (5.0.2195) do not:
      #29  BinarySDToSecurityDescriptor   binary SD -> IADsSecurityDescriptor
      #30  SecurityDescriptorToBinarySD   IADsSecurityDescriptor -> binary SD
  Office 2010's InfoPath (IPEDITOR.DLL, IPDESIGN.DLL) delay-loads #30 BY
  ORDINAL: it reads a directory object's nTSecurityDescriptor and looks at
  its DACL to see whether a distribution list hides its membership. Without
  the export the delay-load helper raises 0xC06D007F and InfoPath ends.

  WHAT XP DOES (activeds.dll 5.1.2600.5512, reverse engineered)
  Both exports are thin wrappers (0x77CC5020, 0x77CC5064): they build a
  16-byte CCredentials from the user name, password and flags, call the
  internal conversion with fNTDS = TRUE -- the Active Directory path -- and
  destroy the credentials again. On that path the credentials are never
  used (they only matter for the non-NTDS providers), so ExAds takes the
  three parameters and, as XP, does nothing with them.
    * ConvertSecurityDescriptorToSecDes (#28, 0x77CD58F6): the revision
      from the object, the control bits 0x3FC0 of its Control, owner and
      group trustees turned into SIDs, the DACL and SACL rebuilt ACE by ACE
      in canonical order, the whole made self-relative with AllocADsMem.
    * ConvertSecDescriptorToVariant (#27, 0x77CD6889): the SD's parts put
      into a new SecurityDescriptor object; owner and group named with
      LookupAccountSidW, the ACEs of each ACL named in one LsaLookupSids.
  Windows 2000 exports #27 and #28 too, but they are not XP's: Windows
  2000's #28 always makes a revision-1 SD, answers E_FAIL where XP returns
  the Win32 error, gives a present NULL DACL (everyone allowed) where XP
  gives a present EMPTY one (nobody allowed), and keeps the ACEs in the
  given order; its #27 names every ACE with its own LookupAccountSidW call.
  So ExAds implements XP's two conversions in full instead of delegating.

  WHAT EXADS USES FROM WINDOWS 2000
  ADSI's own COM classes (SecurityDescriptor, AccessControlList,
  AccessControlEntry -- registered by Windows 2000's activeds.dll), the
  ADSI memory and helper routines of adsldpc.dll (AllocADsMem & co.,
  GetDomainDNSNameForDomain, ConvertSidToString -- XP's activeds imports
  the same from its adsldpc.dll), advapi32's security and LSA functions,
  msvcrt's _wcsicmp (XP compares the account names with it) and user32's
  LoadStringW / wsprintfW. The localised names of the built-in groups are
  read from the machine's activeds.dll (string IDs 500000..500006, which
  both systems' activeds carry), so the comparison is in the language of
  the installed Windows 2000, as XP's is in the language of XP.

  ONE DIFFERENCE THAT CANNOT BE REMOVED HERE
  XP's AccessControlEntry objects carry the SID they were made from
  (a private interface, IID {FD145DF2-FD96-4135-9B22-68FF0F6BF5BB}), and
  #30 uses that SID instead of looking the trustee name up again. Windows
  2000's objects have no such interface; ExAds asks for it as XP does and,
  refused, looks the name up -- what Windows 2000's own #28 does too.
===========================================================================*/
#ifndef EXADS_PRIVATE_H
#define EXADS_PRIVATE_H

#include "excore.h"

/*---------------------------------------------------------------------------
  COM and OLE Automation basics.
---------------------------------------------------------------------------*/
typedef LONG    HRESULT;
typedef WCHAR  *BSTR;
typedef USHORT  VARTYPE;
typedef SHORT   VARIANT_BOOL;                 /* VARIANT_TRUE = -1, VARIANT_FALSE = 0 */

typedef struct _EXA_GUID {
    DWORD Data1;
    WORD  Data2;
    WORD  Data3;
    BYTE  Data4[8];
} EXA_GUID;
typedef const EXA_GUID *EXA_REFGUID;

#define EXA_S_OK                 ((HRESULT)0x00000000L)
#define EXA_E_FAIL               ((HRESULT)0x80004005L)
#define EXA_E_OUTOFMEMORY        ((HRESULT)0x8007000EL)
#define EXA_E_INVALIDARG         ((HRESULT)0x80070057L)
/* HRESULT_FROM_WIN32(ERROR_INVALID_SID): a trustee that is neither a name
   nor a valid string SID. */
#define EXA_E_INVALID_SID        ((HRESULT)0x80070539L)
/* HRESULT_FROM_WIN32(ERROR_INVALID_ACL), XP's answer for an ACE type its
   builder does not know (above 8). */
#define EXA_E_INVALID_ACE_TYPE   ((HRESULT)0x80070538L)
/* HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE): the domain controller a
   name was sent to cannot be reached -- XP then rediscovers one. */
#define EXA_E_SERVER_UNAVAILABLE ((HRESULT)0x800706BAL)

#define EXA_ERROR_RPC_SERVER_UNAVAILABLE 1722  /* 0x6BA */

/* HRESULT_FROM_WIN32 as XP's activeds spells it: a positive Win32 error
   becomes 0x8007xxxx, anything else (0, or a value that already is an
   HRESULT) passes unchanged. */
#define EXA_HRESULT_FROM_ERROR(error) \
    ((LONG)(error) > 0 ? (HRESULT)(((DWORD)(error) & 0xFFFF) | 0x80070000UL) : (HRESULT)(error))

#define EXA_VT_EMPTY     0
#define EXA_VT_DISPATCH  9

/* VARIANT: 16 bytes, the value at offset 8. Only VT_EMPTY and VT_DISPATCH
   are made or read here. */
typedef struct _EXA_VARIANT {
    VARTYPE vt;
    WORD    reserved1;
    WORD    reserved2;
    WORD    reserved3;
    union {
        struct _EXA_DISPATCH *dispatch;     /* VT_DISPATCH */
        LONG                  longValue;
        DWORD                 padding[2];   /* the union is 8 bytes; DWORDs keep the
                                               structure 4-byte aligned, as a VARIANT
                                               passed by value on the x86 stack is */
    } value;
} EXA_VARIANT;

/*---------------------------------------------------------------------------
  The COM interfaces used. Each vtable lists every method up to the last
  one called, in the order of iads.h / oaidl.h, so the offsets are the
  interfaces' own (noted beside each method as XP's code calls it).
---------------------------------------------------------------------------*/
typedef struct _EXA_UNKNOWN EXA_UNKNOWN;
typedef struct _EXA_UNKNOWN_VTBL {
    HRESULT (WINAPI *QueryInterface)(EXA_UNKNOWN *self, EXA_REFGUID iid, void **object);  /* 0x00 */
    ULONG   (WINAPI *AddRef)(EXA_UNKNOWN *self);                                           /* 0x04 */
    ULONG   (WINAPI *Release)(EXA_UNKNOWN *self);                                          /* 0x08 */
} EXA_UNKNOWN_VTBL;
struct _EXA_UNKNOWN { const EXA_UNKNOWN_VTBL *lpVtbl; };

/* IDispatch's four methods, between IUnknown and every ADSI interface. */
#define EXA_IDISPATCH_METHODS(Self)                                                       \
    HRESULT (WINAPI *GetTypeInfoCount)(Self *self, UINT *count);               /* 0x0C */ \
    HRESULT (WINAPI *GetTypeInfo)(Self *self, UINT index, DWORD lcid, void **info);  /* 0x10 */ \
    HRESULT (WINAPI *GetIDsOfNames)(Self *self, EXA_REFGUID iid, WCHAR **names,       \
                                    UINT count, DWORD lcid, LONG *ids);        /* 0x14 */ \
    HRESULT (WINAPI *Invoke)(Self *self, LONG id, EXA_REFGUID iid, DWORD lcid, WORD flags, \
                             void *parameters, EXA_VARIANT *result, void *exception,  \
                             UINT *argumentError);                             /* 0x18 */

typedef struct _EXA_DISPATCH EXA_DISPATCH;
typedef struct _EXA_DISPATCH_VTBL {
    HRESULT (WINAPI *QueryInterface)(EXA_DISPATCH *self, EXA_REFGUID iid, void **object);
    ULONG   (WINAPI *AddRef)(EXA_DISPATCH *self);
    ULONG   (WINAPI *Release)(EXA_DISPATCH *self);
    EXA_IDISPATCH_METHODS(EXA_DISPATCH)
} EXA_DISPATCH_VTBL;
struct _EXA_DISPATCH { const EXA_DISPATCH_VTBL *lpVtbl; };

/* IADsSecurityDescriptor {B8C787CA-9BDD-11D0-852C-00C04FD8D503}. */
typedef struct _EXA_SECURITY_DESCRIPTOR EXA_SECURITY_DESCRIPTOR;
typedef struct _EXA_SECURITY_DESCRIPTOR_VTBL {
    HRESULT (WINAPI *QueryInterface)(EXA_SECURITY_DESCRIPTOR *self, EXA_REFGUID iid, void **object);
    ULONG   (WINAPI *AddRef)(EXA_SECURITY_DESCRIPTOR *self);
    ULONG   (WINAPI *Release)(EXA_SECURITY_DESCRIPTOR *self);
    EXA_IDISPATCH_METHODS(EXA_SECURITY_DESCRIPTOR)
    HRESULT (WINAPI *get_Revision)(EXA_SECURITY_DESCRIPTOR *self, LONG *revision);            /* 0x1C */
    HRESULT (WINAPI *put_Revision)(EXA_SECURITY_DESCRIPTOR *self, LONG revision);             /* 0x20 */
    HRESULT (WINAPI *get_Control)(EXA_SECURITY_DESCRIPTOR *self, LONG *control);              /* 0x24 */
    HRESULT (WINAPI *put_Control)(EXA_SECURITY_DESCRIPTOR *self, LONG control);               /* 0x28 */
    HRESULT (WINAPI *get_Owner)(EXA_SECURITY_DESCRIPTOR *self, BSTR *owner);                  /* 0x2C */
    HRESULT (WINAPI *put_Owner)(EXA_SECURITY_DESCRIPTOR *self, BSTR owner);                   /* 0x30 */
    HRESULT (WINAPI *get_OwnerDefaulted)(EXA_SECURITY_DESCRIPTOR *self, VARIANT_BOOL *value); /* 0x34 */
    HRESULT (WINAPI *put_OwnerDefaulted)(EXA_SECURITY_DESCRIPTOR *self, VARIANT_BOOL value);  /* 0x38 */
    HRESULT (WINAPI *get_Group)(EXA_SECURITY_DESCRIPTOR *self, BSTR *group);                  /* 0x3C */
    HRESULT (WINAPI *put_Group)(EXA_SECURITY_DESCRIPTOR *self, BSTR group);                   /* 0x40 */
    HRESULT (WINAPI *get_GroupDefaulted)(EXA_SECURITY_DESCRIPTOR *self, VARIANT_BOOL *value); /* 0x44 */
    HRESULT (WINAPI *put_GroupDefaulted)(EXA_SECURITY_DESCRIPTOR *self, VARIANT_BOOL value);  /* 0x48 */
    HRESULT (WINAPI *get_DiscretionaryAcl)(EXA_SECURITY_DESCRIPTOR *self, EXA_DISPATCH **acl);/* 0x4C */
    HRESULT (WINAPI *put_DiscretionaryAcl)(EXA_SECURITY_DESCRIPTOR *self, EXA_DISPATCH *acl); /* 0x50 */
    HRESULT (WINAPI *get_DaclDefaulted)(EXA_SECURITY_DESCRIPTOR *self, VARIANT_BOOL *value);  /* 0x54 */
    HRESULT (WINAPI *put_DaclDefaulted)(EXA_SECURITY_DESCRIPTOR *self, VARIANT_BOOL value);   /* 0x58 */
    HRESULT (WINAPI *get_SystemAcl)(EXA_SECURITY_DESCRIPTOR *self, EXA_DISPATCH **acl);       /* 0x5C */
    HRESULT (WINAPI *put_SystemAcl)(EXA_SECURITY_DESCRIPTOR *self, EXA_DISPATCH *acl);        /* 0x60 */
    HRESULT (WINAPI *get_SaclDefaulted)(EXA_SECURITY_DESCRIPTOR *self, VARIANT_BOOL *value);  /* 0x64 */
    HRESULT (WINAPI *put_SaclDefaulted)(EXA_SECURITY_DESCRIPTOR *self, VARIANT_BOOL value);   /* 0x68 */
} EXA_SECURITY_DESCRIPTOR_VTBL;
struct _EXA_SECURITY_DESCRIPTOR { const EXA_SECURITY_DESCRIPTOR_VTBL *lpVtbl; };

/* IADsAccessControlList {B7EE91CC-9BDD-11D0-852C-00C04FD8D503}. */
typedef struct _EXA_ACCESS_CONTROL_LIST EXA_ACCESS_CONTROL_LIST;
typedef struct _EXA_ACCESS_CONTROL_LIST_VTBL {
    HRESULT (WINAPI *QueryInterface)(EXA_ACCESS_CONTROL_LIST *self, EXA_REFGUID iid, void **object);
    ULONG   (WINAPI *AddRef)(EXA_ACCESS_CONTROL_LIST *self);
    ULONG   (WINAPI *Release)(EXA_ACCESS_CONTROL_LIST *self);
    EXA_IDISPATCH_METHODS(EXA_ACCESS_CONTROL_LIST)
    HRESULT (WINAPI *get_AclRevision)(EXA_ACCESS_CONTROL_LIST *self, LONG *revision);      /* 0x1C */
    HRESULT (WINAPI *put_AclRevision)(EXA_ACCESS_CONTROL_LIST *self, LONG revision);       /* 0x20 */
    HRESULT (WINAPI *get_AceCount)(EXA_ACCESS_CONTROL_LIST *self, LONG *count);            /* 0x24 */
    HRESULT (WINAPI *put_AceCount)(EXA_ACCESS_CONTROL_LIST *self, LONG count);             /* 0x28 */
    HRESULT (WINAPI *AddAce)(EXA_ACCESS_CONTROL_LIST *self, EXA_DISPATCH *ace);            /* 0x2C */
    HRESULT (WINAPI *RemoveAce)(EXA_ACCESS_CONTROL_LIST *self, EXA_DISPATCH *ace);         /* 0x30 */
    HRESULT (WINAPI *CopyAccessList)(EXA_ACCESS_CONTROL_LIST *self, EXA_DISPATCH **copy);  /* 0x34 */
    HRESULT (WINAPI *get__NewEnum)(EXA_ACCESS_CONTROL_LIST *self, EXA_UNKNOWN **enumerator);/* 0x38 */
} EXA_ACCESS_CONTROL_LIST_VTBL;
struct _EXA_ACCESS_CONTROL_LIST { const EXA_ACCESS_CONTROL_LIST_VTBL *lpVtbl; };

/* IADsAccessControlEntry {B4F3A14C-9BDD-11D0-852C-00C04FD8D503}. */
typedef struct _EXA_ACCESS_CONTROL_ENTRY EXA_ACCESS_CONTROL_ENTRY;
typedef struct _EXA_ACCESS_CONTROL_ENTRY_VTBL {
    HRESULT (WINAPI *QueryInterface)(EXA_ACCESS_CONTROL_ENTRY *self, EXA_REFGUID iid, void **object);
    ULONG   (WINAPI *AddRef)(EXA_ACCESS_CONTROL_ENTRY *self);
    ULONG   (WINAPI *Release)(EXA_ACCESS_CONTROL_ENTRY *self);
    EXA_IDISPATCH_METHODS(EXA_ACCESS_CONTROL_ENTRY)
    HRESULT (WINAPI *get_AccessMask)(EXA_ACCESS_CONTROL_ENTRY *self, LONG *mask);              /* 0x1C */
    HRESULT (WINAPI *put_AccessMask)(EXA_ACCESS_CONTROL_ENTRY *self, LONG mask);               /* 0x20 */
    HRESULT (WINAPI *get_AceType)(EXA_ACCESS_CONTROL_ENTRY *self, LONG *type);                 /* 0x24 */
    HRESULT (WINAPI *put_AceType)(EXA_ACCESS_CONTROL_ENTRY *self, LONG type);                  /* 0x28 */
    HRESULT (WINAPI *get_AceFlags)(EXA_ACCESS_CONTROL_ENTRY *self, LONG *flags);               /* 0x2C */
    HRESULT (WINAPI *put_AceFlags)(EXA_ACCESS_CONTROL_ENTRY *self, LONG flags);                /* 0x30 */
    HRESULT (WINAPI *get_Flags)(EXA_ACCESS_CONTROL_ENTRY *self, LONG *flags);                  /* 0x34 */
    HRESULT (WINAPI *put_Flags)(EXA_ACCESS_CONTROL_ENTRY *self, LONG flags);                   /* 0x38 */
    HRESULT (WINAPI *get_ObjectType)(EXA_ACCESS_CONTROL_ENTRY *self, BSTR *guidText);          /* 0x3C */
    HRESULT (WINAPI *put_ObjectType)(EXA_ACCESS_CONTROL_ENTRY *self, BSTR guidText);           /* 0x40 */
    HRESULT (WINAPI *get_InheritedObjectType)(EXA_ACCESS_CONTROL_ENTRY *self, BSTR *guidText); /* 0x44 */
    HRESULT (WINAPI *put_InheritedObjectType)(EXA_ACCESS_CONTROL_ENTRY *self, BSTR guidText);  /* 0x48 */
    HRESULT (WINAPI *get_Trustee)(EXA_ACCESS_CONTROL_ENTRY *self, BSTR *trustee);              /* 0x4C */
    HRESULT (WINAPI *put_Trustee)(EXA_ACCESS_CONTROL_ENTRY *self, BSTR trustee);               /* 0x50 */
} EXA_ACCESS_CONTROL_ENTRY_VTBL;
struct _EXA_ACCESS_CONTROL_ENTRY { const EXA_ACCESS_CONTROL_ENTRY_VTBL *lpVtbl; };

/* Windows XP's private ACE interface {FD145DF2-FD96-4135-9B22-68FF0F6BF5BB}:
   the SID an AccessControlEntry was made from. Windows 2000's objects do
   not implement it (see the file header). */
typedef struct _EXA_ACE_PRIVATE EXA_ACE_PRIVATE;
typedef struct _EXA_ACE_PRIVATE_VTBL {
    HRESULT (WINAPI *QueryInterface)(EXA_ACE_PRIVATE *self, EXA_REFGUID iid, void **object);
    ULONG   (WINAPI *AddRef)(EXA_ACE_PRIVATE *self);
    ULONG   (WINAPI *Release)(EXA_ACE_PRIVATE *self);
    HRESULT (WINAPI *getSid)(EXA_ACE_PRIVATE *self, void **sid, DWORD *sidLength);   /* 0x0C */
    HRESULT (WINAPI *putSid)(EXA_ACE_PRIVATE *self, void *sid, DWORD sidLength);     /* 0x10 */
    HRESULT (WINAPI *isSidValid)(EXA_ACE_PRIVATE *self, BOOL *valid);                /* 0x14 */
} EXA_ACE_PRIVATE_VTBL;
struct _EXA_ACE_PRIVATE { const EXA_ACE_PRIVATE_VTBL *lpVtbl; };

/* IEnumVARIANT {00020404-0000-0000-C000-000000000046}. */
typedef struct _EXA_ENUM_VARIANT EXA_ENUM_VARIANT;
typedef struct _EXA_ENUM_VARIANT_VTBL {
    HRESULT (WINAPI *QueryInterface)(EXA_ENUM_VARIANT *self, EXA_REFGUID iid, void **object);
    ULONG   (WINAPI *AddRef)(EXA_ENUM_VARIANT *self);
    ULONG   (WINAPI *Release)(EXA_ENUM_VARIANT *self);
    HRESULT (WINAPI *Next)(EXA_ENUM_VARIANT *self, ULONG count, EXA_VARIANT *items, ULONG *fetched); /* 0x0C */
} EXA_ENUM_VARIANT_VTBL;
struct _EXA_ENUM_VARIANT { const EXA_ENUM_VARIANT_VTBL *lpVtbl; };

/* The class and interface IDs (exads.c). */
extern const EXA_GUID ExaIidIUnknown;
extern const EXA_GUID ExaIidIDispatch;
extern const EXA_GUID ExaIidIEnumVariant;
extern const EXA_GUID ExaIidSecurityDescriptor;
extern const EXA_GUID ExaIidAccessControlList;
extern const EXA_GUID ExaIidAccessControlEntry;
extern const EXA_GUID ExaIidAcePrivate;
extern const EXA_GUID ExaClsidSecurityDescriptor;
extern const EXA_GUID ExaClsidAccessControlList;
extern const EXA_GUID ExaClsidAccessControlEntry;

#define EXA_CLSCTX_INPROC_SERVER 1

/*---------------------------------------------------------------------------
  Security structures (winnt.h).
---------------------------------------------------------------------------*/
typedef void *PSID;

typedef struct _EXA_ACL {
    BYTE AclRevision;
    BYTE Sbz1;
    WORD AclSize;
    WORD AceCount;
    WORD Sbz2;
} EXA_ACL;

typedef struct _EXA_ACE_HEADER {
    BYTE AceType;
    BYTE AceFlags;
    WORD AceSize;
} EXA_ACE_HEADER;

/* The ACE types XP's converters handle (winnt.h numbering). */
#define EXA_ACCESS_ALLOWED_ACE_TYPE           0
#define EXA_ACCESS_DENIED_ACE_TYPE            1
#define EXA_SYSTEM_AUDIT_ACE_TYPE             2
#define EXA_SYSTEM_ALARM_ACE_TYPE             3
#define EXA_ACCESS_ALLOWED_COMPOUND_ACE_TYPE  4
#define EXA_ACCESS_ALLOWED_OBJECT_ACE_TYPE    5
#define EXA_ACCESS_DENIED_OBJECT_ACE_TYPE     6
#define EXA_SYSTEM_AUDIT_OBJECT_ACE_TYPE      7
#define EXA_SYSTEM_ALARM_OBJECT_ACE_TYPE      8

#define EXA_INHERITED_ACE                     0x10   /* AceFlags bit */
#define EXA_ACE_OBJECT_TYPE_PRESENT           0x1    /* object ACE Flags */
#define EXA_ACE_INHERITED_OBJECT_TYPE_PRESENT 0x2

/* An absolute SECURITY_DESCRIPTOR (InitializeSecurityDescriptor's form). */
#define EXA_SECURITY_DESCRIPTOR_MIN_LENGTH    20
/* The control bits XP takes from the object: SE_DACL_UNTRUSTED ..
   SE_SACL_PROTECTED (0x0040..0x2000), what SetSecurityDescriptorControl
   lets a caller set. */
#define EXA_SETTABLE_CONTROL_BITS             0x3FC0

typedef enum _EXA_ACL_INFORMATION_CLASS {
    ExaAclRevisionInformation = 1,
    ExaAclSizeInformation     = 2
} EXA_ACL_INFORMATION_CLASS;

typedef struct _EXA_ACL_SIZE_INFORMATION {
    DWORD AceCount;
    DWORD AclBytesInUse;
    DWORD AclBytesFree;
} EXA_ACL_SIZE_INFORMATION;

typedef int EXA_SID_NAME_USE;
#define EXA_SID_TYPE_DOMAIN            3
#define EXA_SID_TYPE_WELL_KNOWN_GROUP  5
#define EXA_SID_TYPE_INVALID           7
#define EXA_SID_TYPE_UNKNOWN           8

/*---------------------------------------------------------------------------
  The LSA's name lookup (ntsecapi.h).
---------------------------------------------------------------------------*/
typedef struct _EXA_LSA_UNICODE_STRING {
    USHORT Length;                  /* bytes, without a terminator */
    USHORT MaximumLength;
    WCHAR *Buffer;
} EXA_LSA_UNICODE_STRING;

typedef struct _EXA_LSA_OBJECT_ATTRIBUTES {
    ULONG  Length;
    HANDLE RootDirectory;
    void  *ObjectName;
    ULONG  Attributes;
    void  *SecurityDescriptor;
    void  *SecurityQualityOfService;
} EXA_LSA_OBJECT_ATTRIBUTES;

typedef struct _EXA_LSA_TRUST_INFORMATION {
    EXA_LSA_UNICODE_STRING Name;
    PSID                   Sid;
} EXA_LSA_TRUST_INFORMATION;

typedef struct _EXA_LSA_REFERENCED_DOMAIN_LIST {
    ULONG                      Entries;
    EXA_LSA_TRUST_INFORMATION *Domains;
} EXA_LSA_REFERENCED_DOMAIN_LIST;

typedef struct _EXA_LSA_TRANSLATED_NAME {
    EXA_SID_NAME_USE       Use;
    EXA_LSA_UNICODE_STRING Name;
    LONG                   DomainIndex;
} EXA_LSA_TRANSLATED_NAME;

#define EXA_POLICY_LOOKUP_NAMES 0x00000800

/*---------------------------------------------------------------------------
  The Windows 2000 functions ExAds uses, imported by name.
---------------------------------------------------------------------------*/
/* kernel32 */
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);
__declspec(dllimport) HANDLE  WINAPI LocalFree(HANDLE memory);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) LONG    WINAPI InterlockedCompareExchange(LONG volatile *target, LONG value,
                                                                LONG comparand);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD milliseconds);

/* user32 */
__declspec(dllimport) int WINAPI LoadStringW(HINSTANCE module, UINT id, LPWSTR buffer, int bufferLength);
__declspec(dllimport) int __cdecl wsprintfW(LPWSTR buffer, LPCWSTR format, ...);

/* msvcrt (XP's activeds compares and copies the names with these) */
__declspec(dllimport) int     __cdecl _wcsicmp(const WCHAR *first, const WCHAR *second);
__declspec(dllimport) SIZE_T  __cdecl wcslen(const WCHAR *text);
__declspec(dllimport) WCHAR * __cdecl wcscpy(WCHAR *destination, const WCHAR *source);
__declspec(dllimport) WCHAR * __cdecl wcsncpy(WCHAR *destination, const WCHAR *source, SIZE_T count);
__declspec(dllimport) WCHAR * __cdecl wcscat(WCHAR *destination, const WCHAR *source);

/* advapi32: security descriptors, ACLs and SIDs */
__declspec(dllimport) BOOL  WINAPI InitializeSecurityDescriptor(void *descriptor, DWORD revision);
__declspec(dllimport) BOOL  WINAPI SetSecurityDescriptorControl(void *descriptor, WORD bitsOfInterest,
                                                                WORD bitsToSet);
__declspec(dllimport) BOOL  WINAPI SetSecurityDescriptorOwner(void *descriptor, PSID owner, BOOL defaulted);
__declspec(dllimport) BOOL  WINAPI SetSecurityDescriptorGroup(void *descriptor, PSID group, BOOL defaulted);
__declspec(dllimport) BOOL  WINAPI SetSecurityDescriptorDacl(void *descriptor, BOOL present, EXA_ACL *dacl,
                                                             BOOL defaulted);
__declspec(dllimport) BOOL  WINAPI SetSecurityDescriptorSacl(void *descriptor, BOOL present, EXA_ACL *sacl,
                                                             BOOL defaulted);
__declspec(dllimport) DWORD WINAPI GetSecurityDescriptorLength(void *descriptor);
__declspec(dllimport) BOOL  WINAPI MakeSelfRelativeSD(void *absolute, void *selfRelative, DWORD *length);
__declspec(dllimport) BOOL  WINAPI GetSecurityDescriptorControl(void *descriptor, WORD *control,
                                                                DWORD *revision);
__declspec(dllimport) BOOL  WINAPI GetSecurityDescriptorOwner(void *descriptor, PSID *owner, BOOL *defaulted);
__declspec(dllimport) BOOL  WINAPI GetSecurityDescriptorGroup(void *descriptor, PSID *group, BOOL *defaulted);
__declspec(dllimport) BOOL  WINAPI GetSecurityDescriptorDacl(void *descriptor, BOOL *present, EXA_ACL **dacl,
                                                             BOOL *defaulted);
__declspec(dllimport) BOOL  WINAPI GetSecurityDescriptorSacl(void *descriptor, BOOL *present, EXA_ACL **sacl,
                                                             BOOL *defaulted);
__declspec(dllimport) BOOL  WINAPI InitializeAcl(EXA_ACL *acl, DWORD length, DWORD revision);
__declspec(dllimport) BOOL  WINAPI AddAce(EXA_ACL *acl, DWORD revision, DWORD startingIndex, void *aces,
                                          DWORD length);
__declspec(dllimport) BOOL  WINAPI GetAce(EXA_ACL *acl, DWORD index, void **ace);
__declspec(dllimport) BOOL  WINAPI GetAclInformation(EXA_ACL *acl, void *information, DWORD length,
                                                     EXA_ACL_INFORMATION_CLASS informationClass);
__declspec(dllimport) DWORD WINAPI GetLengthSid(PSID sid);
__declspec(dllimport) BOOL  WINAPI IsValidSid(PSID sid);
__declspec(dllimport) BOOL  WINAPI ConvertStringSidToSidW(LPCWSTR text, PSID *sid);
__declspec(dllimport) BOOL  WINAPI LookupAccountNameW(LPCWSTR systemName, LPCWSTR accountName, PSID sid,
                                                      DWORD *sidLength, LPWSTR domainName,
                                                      DWORD *domainNameLength, EXA_SID_NAME_USE *use);
__declspec(dllimport) BOOL  WINAPI LookupAccountSidW(LPCWSTR systemName, PSID sid, LPWSTR name,
                                                     DWORD *nameLength, LPWSTR domainName,
                                                     DWORD *domainNameLength, EXA_SID_NAME_USE *use);

/* advapi32: the LSA */
__declspec(dllimport) NTSTATUS WINAPI LsaOpenPolicy(EXA_LSA_UNICODE_STRING *systemName,
                                                    EXA_LSA_OBJECT_ATTRIBUTES *attributes,
                                                    DWORD desiredAccess, HANDLE *policy);
__declspec(dllimport) NTSTATUS WINAPI LsaLookupSids(HANDLE policy, ULONG count, PSID *sids,
                                                    EXA_LSA_REFERENCED_DOMAIN_LIST **domains,
                                                    EXA_LSA_TRANSLATED_NAME **names);
__declspec(dllimport) NTSTATUS WINAPI LsaClose(HANDLE policy);
__declspec(dllimport) NTSTATUS WINAPI LsaFreeMemory(void *buffer);
__declspec(dllimport) ULONG    WINAPI LsaNtStatusToWinError(NTSTATUS status);

/* ole32 / oleaut32 */
__declspec(dllimport) HRESULT WINAPI CoCreateInstance(EXA_REFGUID clsid, EXA_UNKNOWN *outer, DWORD context,
                                                      EXA_REFGUID iid, void **object);
__declspec(dllimport) HRESULT WINAPI CLSIDFromString(const WCHAR *text, EXA_GUID *guid);
__declspec(dllimport) int     WINAPI StringFromGUID2(EXA_REFGUID guid, WCHAR *text, int textLength);
__declspec(dllimport) BSTR    WINAPI SysAllocString(const WCHAR *text);
__declspec(dllimport) VOID    WINAPI SysFreeString(BSTR text);
__declspec(dllimport) VOID    WINAPI VariantInit(EXA_VARIANT *value);
__declspec(dllimport) HRESULT WINAPI VariantClear(EXA_VARIANT *value);

/* adsldpc: ADSI's memory and the directory helpers XP's activeds uses */
__declspec(dllimport) void   *WINAPI AllocADsMem(DWORD bytes);         /* zero-filled */
__declspec(dllimport) BOOL    WINAPI FreeADsMem(void *memory);
__declspec(dllimport) WCHAR  *WINAPI AllocADsStr(const WCHAR *text);
__declspec(dllimport) BOOL    WINAPI FreeADsStr(WCHAR *text);
/* The DNS name of a domain and one of its domain controllers: domainName
   NULL for the machine's own domain; forceRediscovery asks the locator for a
   fresh controller. Both outputs hold MAX_PATH characters. S_OK when found. */
__declspec(dllimport) HRESULT WINAPI GetDomainDNSNameForDomain(LPCWSTR domainName, BOOL forceRediscovery,
                                                               BOOL reserved, LPWSTR serverName,
                                                               LPWSTR domainDnsName);
/* A SID's "S-1-..." text, into a buffer of MAX_PATH characters. */
__declspec(dllimport) HRESULT WINAPI ConvertSidToString(PSID sid, LPWSTR text);

#define EXA_MAX_PATH 260

/* Copies count bytes (XP copies its SIDs, GUIDs and names with rep movsd /
   movsb; byte for byte here, free of alignment assumptions). */
static __inline void ExaCopyBytes(void *destination, const void *source, DWORD count)
{
    DWORD index;
    for (index = 0; index < count; index++)
        ((BYTE *)destination)[index] = ((const BYTE *)source)[index];
}

/*---------------------------------------------------------------------------
  The two conversions (exads_tobinary.c, exads_toobject.c) and the trustee
  names they share (exads_trustee.c). serverName and the credentials'
  absence are as the exports received them; see exads.c.
---------------------------------------------------------------------------*/
/* XP's ConvertSecurityDescriptorToSecDes on the Active Directory path:
   *binary receives a self-relative SD from AllocADsMem (the caller frees
   it with FreeADsMem), *binaryLength its size; both 0 on failure. */
HRESULT ExaSecurityDescriptorToBinary(LPCWSTR serverName, EXA_SECURITY_DESCRIPTOR *descriptor,
                                      void **binary, DWORD *binaryLength);

/* XP's ConvertSecDescriptorToVariant on the Active Directory path: *result
   (VariantInit'ed first) receives VT_DISPATCH, a new SecurityDescriptor. */
HRESULT ExaBinaryToSecurityDescriptor(LPCWSTR serverName, void *binary, EXA_VARIANT *result);

/* A trustee name ("DOMAIN\name", "name" or "S-1-...") as a SID: *sid from
   AllocADsMem, *sidLength its size. */
HRESULT ExaTrusteeToSid(LPCWSTR serverName, LPCWSTR trustee, PSID *sid, DWORD *sidLength);

/* A SID as the owner's or group's trustee name: "DOMAIN\name", "name", or
   the "S-1-..." text when no name is found; *name from AllocADsMem /
   AllocADsStr (free with FreeADsStr). */
HRESULT ExaSidToTrustee(LPCWSTR serverName, PSID sid, LPWSTR *name);

/* A GUID as the "{...}" text ADSI's objects hold, in a new BSTR. */
HRESULT ExaGuidToBstr(const EXA_GUID *guid, BSTR *text);

#endif /* EXADS_PRIVATE_H */
