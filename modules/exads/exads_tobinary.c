/*===========================================================================
  exads_tobinary.c -- ADSI's security-descriptor object to a binary,
  self-relative security descriptor, as Windows XP's activeds.dll does it
  (ConvertSecurityDescriptorToSecDes, XP 0x77CD58F6, on the Active
  Directory path). SecurityDescriptorToBinarySD (#30, exads.c) calls it.

    ExaSecurityDescriptorToBinary   XP 0x77CD58F6
    ExaTrusteeOfDescriptor          XP 0x77CD4FDD (owner), 0x77CD507B (group)
    ExaAclOfDescriptor              XP 0x77CD57A8 (DACL), 0x77CD584F (SACL)
    ExaAclFromList                  XP 0x77CD542C
    ExaAceFromEntry                 XP 0x77CD5119
    ExaAddAcesOfClass               XP 0x77CD46FE, ten times (canonical order)

  Where XP's code goes wrong in a way no caller can rely on -- an ACE
  enumeration shorter than the list's AceCount (XP calls through an
  uninitialised pointer), a compound ACE (XP writes 12 bytes past its
  block), a failed MakeSelfRelativeSD (XP frees the block twice) -- ExAds
  gives the error XP's next step would give, without the memory fault;
  each place is marked "XP defect". Everything else, the leaks on failure
  paths aside, is XP's: the same calls in the same order, the same bytes.
===========================================================================*/
#include "exads_private.h"

/*---------------------------------------------------------------------------
  The ACE builder -- XP 0x77CD5119: one IADsAccessControlEntry as the
  bytes of an ACE, from ADSI's allocator.

  The trustee's SID comes from XP's private ACE interface when the object
  has one and holds a valid SID (Windows 2000's objects do not), else from
  the trustee name (ExaTrusteeToSid). The layout per type, as XP sizes it:
    types 0..3 (allowed, denied, audit, alarm): header, mask, SID;
    type 4 (compound): AceSize = SID + 12, the SID written from 0x18 --
      past the block XP allocates (XP defect: here the block has room for
      it); never part of a result, the canonical passes refuse type 4;
    types 5..8 (object ACEs): header, mask, Flags, the object-type GUID and
      the inherited-object-type GUID where Flags says so, the SID -- and
      AceSize 32 bytes more than that (XP adds 0x30 to SID - 4 + 16 per
      GUID), the extra bytes zero (AllocADsMem zero-fills). Both GUID texts
      are converted with CLSIDFromString whatever Flags says, so a text
      that is not a GUID fails the conversion;
    any other type: ERROR_INVALID_ACL.
---------------------------------------------------------------------------*/
/* The SID XP's private ACE interface holds, when the object offers one. */
static HRESULT ExaSidOfEntry(EXA_ACCESS_CONTROL_ENTRY *entry, PSID *sid, DWORD *sidLength)
{
    EXA_ACE_PRIVATE *privateEntry = NULL;
    BOOL valid = FALSE;
    HRESULT status;

    status = entry->lpVtbl->QueryInterface(entry, &ExaIidAcePrivate, (void **)&privateEntry);
    if (status >= 0) {
        status = privateEntry->lpVtbl->isSidValid(privateEntry, &valid);
        if (status >= 0 && !valid)
            status = EXA_E_FAIL;
        if (status >= 0)
            status = privateEntry->lpVtbl->getSid(privateEntry, sid, sidLength);
        privateEntry->lpVtbl->Release(privateEntry);
    }
    return status;
}

static HRESULT ExaAceFromEntry(LPCWSTR serverName, EXA_ACCESS_CONTROL_ENTRY *entry, BYTE **aceOut)
{
    LONG     aceType = 0;
    LONG     aceFlags = 0;
    LONG     accessMask = 0;
    LONG     objectFlags = 0;
    BSTR     trustee = NULL;
    BSTR     objectTypeText = NULL;
    BSTR     inheritedObjectTypeText = NULL;
    EXA_GUID objectType;
    EXA_GUID inheritedObjectType;
    PSID     sid = NULL;
    DWORD    sidLength = 0;
    DWORD    aceSize;
    BYTE    *ace;
    BYTE    *cursor;
    HRESULT  status;

    status = entry->lpVtbl->get_AceType(entry, &aceType);
    if (status < 0)
        goto done;
    status = entry->lpVtbl->get_Trustee(entry, &trustee);
    if (status < 0)
        goto done;
    if (ExaSidOfEntry(entry, &sid, &sidLength) < 0)
        status = ExaTrusteeToSid(serverName, trustee, &sid, &sidLength);
    if (status < 0)
        goto done;
    status = entry->lpVtbl->get_AceFlags(entry, &aceFlags);
    if (status < 0)
        goto done;
    status = entry->lpVtbl->get_AccessMask(entry, &accessMask);
    if (status < 0)
        goto done;

    switch (aceType) {
    case EXA_ACCESS_ALLOWED_ACE_TYPE:
    case EXA_ACCESS_DENIED_ACE_TYPE:
    case EXA_SYSTEM_AUDIT_ACE_TYPE:
    case EXA_SYSTEM_ALARM_ACE_TYPE:
        aceSize = sidLength + 8;
        ace = (BYTE *)AllocADsMem(aceSize);
        if (ace == NULL) {
            status = EXA_E_OUTOFMEMORY;
            goto done;
        }
        cursor = ace + 8;
        break;

    case EXA_ACCESS_ALLOWED_COMPOUND_ACE_TYPE:
        /* XP defect: XP allocates SID + 12 and writes the SID at 0x18. */
        aceSize = sidLength + 12;
        ace = (BYTE *)AllocADsMem(0x18 + sidLength);
        if (ace == NULL) {
            status = EXA_E_OUTOFMEMORY;
            goto done;
        }
        *(WORD *)(ace + 0x14) = 0;
        cursor = ace + 0x18;
        break;

    case EXA_ACCESS_ALLOWED_OBJECT_ACE_TYPE:
    case EXA_ACCESS_DENIED_OBJECT_ACE_TYPE:
    case EXA_SYSTEM_AUDIT_OBJECT_ACE_TYPE:
    case EXA_SYSTEM_ALARM_OBJECT_ACE_TYPE:
        aceSize = sidLength - 4;
        status = entry->lpVtbl->get_AceFlags(entry, &aceFlags);       /* XP reads it again */
        if (status < 0)
            goto done;
        status = entry->lpVtbl->get_Flags(entry, &objectFlags);
        if (status < 0)
            goto done;
        if (objectFlags & EXA_ACE_OBJECT_TYPE_PRESENT)
            aceSize += sizeof(EXA_GUID);
        if (objectFlags & EXA_ACE_INHERITED_OBJECT_TYPE_PRESENT)
            aceSize += sizeof(EXA_GUID);
        status = entry->lpVtbl->get_ObjectType(entry, &objectTypeText);
        if (status < 0)
            goto done;
        status = CLSIDFromString(objectTypeText, &objectType);
        if (status < 0)
            goto done;
        status = entry->lpVtbl->get_InheritedObjectType(entry, &inheritedObjectTypeText);
        if (status < 0)
            goto done;
        status = CLSIDFromString(inheritedObjectTypeText, &inheritedObjectType);
        if (status < 0)
            goto done;
        aceSize += 0x30;
        ace = (BYTE *)AllocADsMem(aceSize);
        if (ace == NULL) {
            status = EXA_E_OUTOFMEMORY;
            goto done;
        }
        *(DWORD *)(ace + 8) = (DWORD)objectFlags;
        cursor = ace + 12;
        if (objectFlags & EXA_ACE_OBJECT_TYPE_PRESENT) {
            ExaCopyBytes(cursor, &objectType, sizeof(EXA_GUID));
            cursor += sizeof(EXA_GUID);
        }
        if (objectFlags & EXA_ACE_INHERITED_OBJECT_TYPE_PRESENT) {
            ExaCopyBytes(cursor, &inheritedObjectType, sizeof(EXA_GUID));
            cursor += sizeof(EXA_GUID);
        }
        break;

    default:
        status = EXA_E_INVALID_ACE_TYPE;
        goto done;
    }

    ace[0] = (BYTE)aceType;
    ace[1] = (BYTE)aceFlags;
    *(WORD *)(ace + 2) = (WORD)aceSize;
    *(DWORD *)(ace + 4) = (DWORD)accessMask;
    ExaCopyBytes(cursor, sid, sidLength);
    *aceOut = ace;

done:
    if (trustee != NULL)
        SysFreeString(trustee);
    if (sid != NULL)
        FreeADsMem(sid);
    if (objectTypeText != NULL)
        SysFreeString(objectTypeText);
    if (inheritedObjectTypeText != NULL)
        SysFreeString(inheritedObjectTypeText);
    return status;
}

/*---------------------------------------------------------------------------
  Canonical order -- XP 0x77CD542C runs 0x77CD46FE once per row of this
  table (its stack initialisers, 10 rows of 6 flags): the explicit ACEs
  first, then the inherited ones (AceFlags INHERITED_ACE, 0x10), each half
  as audit, deny, deny-object, allow, allow-object, the given order kept
  inside a class. An ACE of any other type (alarm 3, compound 4, alarm
  object 8) stops the pass that meets it with E_INVALIDARG.
---------------------------------------------------------------------------*/
typedef struct _EXA_CANONICAL_PASS {
    BYTE inherited;            /* (AceFlags & INHERITED_ACE) >> 4 must equal this */
    BYTE accessDenied;         /* type 1 */
    BYTE accessDeniedObject;   /* type 6 */
    BYTE accessAllowed;        /* type 0 */
    BYTE accessAllowedObject;  /* type 5 */
    BYTE audit;                /* types 2 and 7 */
} EXA_CANONICAL_PASS;

static const EXA_CANONICAL_PASS kCanonicalPasses[10] = {
    /* inherited denied deniedObj allowed allowedObj audit */
    { 0,         0,     0,        0,      0,         1 },
    { 0,         1,     0,        0,      0,         0 },
    { 0,         0,     1,        0,      0,         0 },
    { 0,         0,     0,        1,      0,         0 },
    { 0,         0,     0,        0,      1,         0 },
    { 1,         0,     0,        0,      0,         1 },
    { 1,         1,     0,        0,      0,         0 },
    { 1,         0,     1,        0,      0,         0 },
    { 1,         0,     0,        1,      0,         0 },
    { 1,         0,     0,        0,      1,         0 },
};

/* Appends to acl, at *aceIndex onwards, the ACEs of the class one pass
   takes; *aceIndex counts every AddAce attempt, as XP's does. */
static HRESULT ExaAddAcesOfClass(EXA_ACL *acl, DWORD aclRevision, BYTE **aces, DWORD aceCount,
                                 DWORD *aceIndex, const EXA_CANONICAL_PASS *pass)
{
    DWORD   next = *aceIndex;
    DWORD   position;
    HRESULT status = EXA_S_OK;

    for (position = 0; position < aceCount; position++) {
        const EXA_ACE_HEADER *header = (const EXA_ACE_HEADER *)aces[position];
        BOOL take;

        if (((header->AceFlags & EXA_INHERITED_ACE) >> 4) != pass->inherited)
            continue;
        switch (header->AceType) {
        case EXA_ACCESS_ALLOWED_ACE_TYPE:        take = pass->accessAllowed;       break;
        case EXA_ACCESS_DENIED_ACE_TYPE:         take = pass->accessDenied;        break;
        case EXA_SYSTEM_AUDIT_ACE_TYPE:
        case EXA_SYSTEM_AUDIT_OBJECT_ACE_TYPE:   take = pass->audit;               break;
        case EXA_ACCESS_ALLOWED_OBJECT_ACE_TYPE: take = pass->accessAllowedObject; break;
        case EXA_ACCESS_DENIED_OBJECT_ACE_TYPE:  take = pass->accessDeniedObject;  break;
        default:
            *aceIndex = next;
            return EXA_E_INVALIDARG;
        }
        if (!take)
            continue;
        if (!AddAce(acl, aclRevision, next++, (void *)header, header->AceSize)) {
            status = EXA_HRESULT_FROM_ERROR(GetLastError());
            if (status < 0)
                break;
        }
    }
    *aceIndex = next;
    return status;
}

/*---------------------------------------------------------------------------
  An IADsAccessControlList as a binary ACL -- XP 0x77CD542C: every entry of
  the list's enumerator (as many as AceCount says) built into an ACE, an
  ACL of the list's AclRevision just big enough for them (sum of AceSize +
  8), filled in canonical order.
---------------------------------------------------------------------------*/
static HRESULT ExaAclFromList(LPCWSTR serverName, EXA_ACCESS_CONTROL_LIST *list, EXA_ACL **aclOut)
{
    LONG              aceCount = 0;
    LONG              aclRevision = 0;
    EXA_UNKNOWN      *enumeratorUnknown = NULL;
    EXA_ENUM_VARIANT *enumerator = NULL;
    BYTE            **aces = NULL;
    DWORD             builtCount = 0;
    DWORD             aclSize;
    DWORD             aceIndex;
    EXA_ACL          *acl = NULL;
    int               pass;
    HRESULT           status;

    status = list->lpVtbl->get_AceCount(list, &aceCount);
    if (status < 0)
        goto done;
    status = list->lpVtbl->get__NewEnum(list, &enumeratorUnknown);
    if (status < 0)
        goto done;
    status = enumeratorUnknown->lpVtbl->QueryInterface(enumeratorUnknown, &ExaIidIEnumVariant,
                                                       (void **)&enumerator);
    if (status < 0)
        goto done;
    aces = (BYTE **)AllocADsMem((DWORD)aceCount * sizeof(BYTE *));
    if (aces == NULL) {
        status = EXA_E_OUTOFMEMORY;
        goto done;
    }

    while (builtCount < (DWORD)aceCount) {
        EXA_VARIANT item;
        ULONG fetched = 0;
        EXA_ACCESS_CONTROL_ENTRY *entry = NULL;

        VariantInit(&item);
        status = enumerator->lpVtbl->Next(enumerator, 1, &item, &fetched);
        if (status < 0)
            goto done;
        /* XP defect: XP queries whatever the item holds; an enumeration
           shorter than AceCount would make it call through an
           uninitialised pointer. */
        if (item.vt != EXA_VT_DISPATCH || item.value.dispatch == NULL) {
            VariantClear(&item);
            status = EXA_E_FAIL;
            goto done;
        }
        status = item.value.dispatch->lpVtbl->QueryInterface(item.value.dispatch,
                                                             &ExaIidAccessControlEntry,
                                                             (void **)&entry);
        if (status >= 0)
            status = ExaAceFromEntry(serverName, entry, &aces[builtCount]);
        VariantClear(&item);
        if (entry != NULL)
            entry->lpVtbl->Release(entry);
        if (status < 0)
            goto done;
        builtCount++;
    }

    aclSize = 8;                                 /* the ACL header */
    for (aceIndex = 0; aceIndex < builtCount; aceIndex++)
        aclSize += ((const EXA_ACE_HEADER *)aces[aceIndex])->AceSize;
    acl = (EXA_ACL *)AllocADsMem(aclSize);
    if (acl == NULL) {
        status = EXA_E_OUTOFMEMORY;
        goto done;
    }
    status = list->lpVtbl->get_AclRevision(list, &aclRevision);
    if (status < 0)
        goto done;
    if (!InitializeAcl(acl, aclSize, (DWORD)aclRevision)) {
        status = EXA_HRESULT_FROM_ERROR(GetLastError());
        if (status < 0)
            goto done;
    }
    aceIndex = 0;
    for (pass = 0; pass < 10; pass++) {
        status = ExaAddAcesOfClass(acl, (DWORD)aclRevision, aces, builtCount, &aceIndex,
                                   &kCanonicalPasses[pass]);
        if (status < 0)
            goto done;
    }
    *aclOut = acl;
    acl = NULL;

done:
    if (acl != NULL)
        FreeADsMem(acl);                         /* XP leaks it on these paths */
    if (aces != NULL) {
        for (aceIndex = 0; aceIndex < builtCount; aceIndex++)
            FreeADsMem(aces[aceIndex]);
        FreeADsMem(aces);
    }
    if (enumeratorUnknown != NULL)
        enumeratorUnknown->lpVtbl->Release(enumeratorUnknown);
    if (enumerator != NULL)
        enumerator->lpVtbl->Release(enumerator);
    return status;
}

/*---------------------------------------------------------------------------
  The owner or the group -- XP 0x77CD4FDD / 0x77CD507B: the trustee name
  turned into a SID, none for an empty name; a "defaulted" one gives no SID
  and the defaulted flag, whatever its name says.
---------------------------------------------------------------------------*/
typedef enum _EXA_TRUSTEE_ROLE { ExaOwner, ExaGroup } EXA_TRUSTEE_ROLE;

static HRESULT ExaTrusteeOfDescriptor(LPCWSTR serverName, EXA_SECURITY_DESCRIPTOR *descriptor,
                                      EXA_TRUSTEE_ROLE role, PSID *sid, BOOL *defaulted)
{
    BSTR         trustee = NULL;
    VARIANT_BOOL isDefaulted = 0;
    DWORD        sidLength = 0;
    HRESULT      status;

    status = role == ExaOwner ? descriptor->lpVtbl->get_Owner(descriptor, &trustee)
                              : descriptor->lpVtbl->get_Group(descriptor, &trustee);
    if (status >= 0)
        status = role == ExaOwner ? descriptor->lpVtbl->get_OwnerDefaulted(descriptor, &isDefaulted)
                                  : descriptor->lpVtbl->get_GroupDefaulted(descriptor, &isDefaulted);
    if (status >= 0) {
        if (isDefaulted == 0) {
            if (trustee == NULL || trustee[0] == L'\0') {
                *sid = NULL;
            } else {
                status = ExaTrusteeToSid(serverName, trustee, sid, &sidLength);
                if (status < 0)
                    goto done;
            }
            *defaulted = FALSE;
        } else {
            *sid = NULL;
            *defaulted = TRUE;
        }
    }
done:
    if (trustee != NULL)
        SysFreeString(trustee);
    return status;
}

/*---------------------------------------------------------------------------
  The DACL or the SACL -- XP 0x77CD57A8 / 0x77CD584F: the "defaulted" flag,
  then the list object, if there is one, made into an ACL.
---------------------------------------------------------------------------*/
typedef enum _EXA_ACL_ROLE { ExaDacl, ExaSacl } EXA_ACL_ROLE;

static HRESULT ExaAclOfDescriptor(LPCWSTR serverName, EXA_SECURITY_DESCRIPTOR *descriptor,
                                  EXA_ACL_ROLE role, EXA_ACL **acl, BOOL *defaulted)
{
    VARIANT_BOOL             isDefaulted = 0;
    EXA_DISPATCH            *listDispatch = NULL;
    EXA_ACCESS_CONTROL_LIST *list = NULL;
    HRESULT                  status;

    status = role == ExaDacl ? descriptor->lpVtbl->get_DaclDefaulted(descriptor, &isDefaulted)
                             : descriptor->lpVtbl->get_SaclDefaulted(descriptor, &isDefaulted);
    if (status < 0)
        return status;
    *defaulted = isDefaulted != 0;
    status = role == ExaDacl ? descriptor->lpVtbl->get_DiscretionaryAcl(descriptor, &listDispatch)
                             : descriptor->lpVtbl->get_SystemAcl(descriptor, &listDispatch);
    if (status >= 0) {
        if (listDispatch == NULL) {
            *acl = NULL;
            return status;
        }
        status = listDispatch->lpVtbl->QueryInterface(listDispatch, &ExaIidAccessControlList,
                                                      (void **)&list);
        if (status >= 0)
            status = ExaAclFromList(serverName, list, acl);
    }
    if (listDispatch != NULL)
        listDispatch->lpVtbl->Release(listDispatch);
    if (list != NULL)
        list->lpVtbl->Release(list);
    return status;
}

/* XP's test after each advapi32 call: the failure's Win32 error as an
   HRESULT; a failure that leaves no error (none does) goes on. */
#define EXA_FAIL_UNLESS(succeeded)                               \
    do {                                                         \
        if (!(succeeded)) {                                      \
            status = EXA_HRESULT_FROM_ERROR(GetLastError());     \
            if (status < 0)                                      \
                goto failed;                                     \
        }                                                        \
    } while (0)

/*---------------------------------------------------------------------------
  ExaSecurityDescriptorToBinary -- XP 0x77CD58F6.

  The revision is the object's own (Windows 2000: always 1), so a revision
  other than 1 fails as InitializeSecurityDescriptor fails it; the control
  bits SetSecurityDescriptorControl may set (0x3FC0) come from the object's
  Control. A DACL is present when the object has one or says
  DaclDefaulted; with DaclDefaulted and no list XP makes an EMPTY ACL of
  revision 2 (nobody allowed -- Windows 2000: a NULL one, everyone
  allowed). A SACL is present when the object has one or says
  SaclDefaulted, and then may be NULL.
---------------------------------------------------------------------------*/
HRESULT ExaSecurityDescriptorToBinary(LPCWSTR serverName, EXA_SECURITY_DESCRIPTOR *descriptor,
                                      void **binary, DWORD *binaryLength)
{
    BYTE     absolute[EXA_SECURITY_DESCRIPTOR_MIN_LENGTH];
    LONG     revision = 0;
    LONG     control = 0;
    PSID     owner = NULL;
    PSID     group = NULL;
    BOOL     ownerDefaulted = FALSE;
    BOOL     groupDefaulted = FALSE;
    EXA_ACL *dacl = NULL;
    EXA_ACL *sacl = NULL;
    BOOL     daclDefaulted = FALSE;
    BOOL     saclDefaulted = FALSE;
    BOOL     daclPresent = FALSE;
    BOOL     saclPresent = FALSE;
    DWORD    length;
    void    *selfRelative;
    DWORD    index;
    HRESULT  status;

    for (index = 0; index < sizeof(absolute); index++)
        absolute[index] = 0;

    status = descriptor->lpVtbl->get_Revision(descriptor, &revision);
    if (status < 0)
        goto failed;
    EXA_FAIL_UNLESS(InitializeSecurityDescriptor(absolute, (DWORD)revision));
    status = descriptor->lpVtbl->get_Control(descriptor, &control);
    if (status < 0)
        goto failed;
    EXA_FAIL_UNLESS(SetSecurityDescriptorControl(absolute, EXA_SETTABLE_CONTROL_BITS,
                                                 (WORD)((WORD)control & EXA_SETTABLE_CONTROL_BITS)));

    status = ExaTrusteeOfDescriptor(serverName, descriptor, ExaOwner, &owner, &ownerDefaulted);
    if (status < 0)
        goto failed;
    EXA_FAIL_UNLESS(SetSecurityDescriptorOwner(absolute, owner, ownerDefaulted));
    status = ExaTrusteeOfDescriptor(serverName, descriptor, ExaGroup, &group, &groupDefaulted);
    if (status < 0)
        goto failed;
    EXA_FAIL_UNLESS(SetSecurityDescriptorGroup(absolute, group, groupDefaulted));

    status = ExaAclOfDescriptor(serverName, descriptor, ExaDacl, &dacl, &daclDefaulted);
    if (status < 0)
        goto failed;
    if (dacl != NULL || daclDefaulted) {
        daclPresent = TRUE;
        if (dacl == NULL) {
            dacl = (EXA_ACL *)AllocADsMem(8);
            if (dacl == NULL) {
                status = EXA_E_OUTOFMEMORY;
                goto failed;
            }
            EXA_FAIL_UNLESS(InitializeAcl(dacl, 8, 2));
        }
    }
    EXA_FAIL_UNLESS(SetSecurityDescriptorDacl(absolute, daclPresent, dacl, daclDefaulted));

    status = ExaAclOfDescriptor(serverName, descriptor, ExaSacl, &sacl, &saclDefaulted);
    if (status < 0)
        goto failed;
    if (sacl != NULL || saclDefaulted)
        saclPresent = TRUE;
    EXA_FAIL_UNLESS(SetSecurityDescriptorSacl(absolute, saclPresent, sacl, saclDefaulted));

    length = GetSecurityDescriptorLength(absolute);
    selfRelative = AllocADsMem(length);
    if (selfRelative == NULL) {
        status = EXA_E_OUTOFMEMORY;
        goto failed;
    }
    if (!MakeSelfRelativeSD(absolute, selfRelative, &length)) {
        /* XP defect: XP frees the block here and again on its way out, and
           returns it freed when no error is left; freed once here, and a
           failure without an error is still a failure. */
        FreeADsMem(selfRelative);
        status = EXA_HRESULT_FROM_ERROR(GetLastError());
        if (status >= 0)
            status = EXA_E_FAIL;
        goto failed;
    }
    *binary = selfRelative;
    *binaryLength = length;
    goto done;

failed:
    *binary = NULL;
    *binaryLength = 0;
done:
    if (dacl != NULL)
        FreeADsMem(dacl);
    if (sacl != NULL)
        FreeADsMem(sacl);
    if (owner != NULL)
        FreeADsMem(owner);
    if (group != NULL)
        FreeADsMem(group);
    return status;
}
