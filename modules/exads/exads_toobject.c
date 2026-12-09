/*===========================================================================
  exads_toobject.c -- a binary security descriptor to ADSI's
  security-descriptor object, as Windows XP's activeds.dll does it
  (ConvertSecDescriptorToVariant, XP 0x77CD6889, on the Active Directory
  path). BinarySDToSecurityDescriptor (#29, exads.c) calls it.

    ExaBinaryToSecurityDescriptor   XP 0x77CD6889
    ExaAclToList                    XP 0x77CD6595
    ExaSidOfAce                     XP 0x77CD6295
    ExaOpenPolicy                   XP 0x77CD5C65
    ExaNameFromLookup               XP 0x77CD5DBD
    ExaEntryFromAce                 XP 0x77CD62D7 (with 0x77CD5F1A)

  The objects are ADSI's own (Windows 2000's activeds.dll registers the
  SecurityDescriptor, AccessControlList and AccessControlEntry classes);
  they are filled in XP's order with XP's values. The owner and the group
  are named one by one (ExaSidToTrustee); the ACEs of an ACL are named
  together, with one LsaLookupSids -- which is where XP's conversion
  differs from Windows 2000's, which names each ACE on its own.
===========================================================================*/
#include "exads_private.h"

/*---------------------------------------------------------------------------
  Where an ACE's SID starts -- XP 0x77CD6295: after the mask for types
  0..3, after the object flags and the GUIDs they announce for types 5..8;
  none for a compound ACE (4) or an unknown type.
---------------------------------------------------------------------------*/
static PSID ExaSidOfAce(const BYTE *ace)
{
    BYTE type = ace[0];
    const BYTE *sid;
    DWORD objectFlags;

    if (type < EXA_ACCESS_ALLOWED_COMPOUND_ACE_TYPE)
        return (PSID)(ace + 8);
    if (type > EXA_ACCESS_ALLOWED_COMPOUND_ACE_TYPE && type <= EXA_SYSTEM_ALARM_OBJECT_ACE_TYPE) {
        objectFlags = *(const DWORD *)(ace + 8);
        sid = ace + 12;
        if (objectFlags & EXA_ACE_OBJECT_TYPE_PRESENT)
            sid += sizeof(EXA_GUID);
        if (objectFlags & EXA_ACE_INHERITED_OBJECT_TYPE_PRESENT)
            sid += sizeof(EXA_GUID);
        return (PSID)sid;
    }
    return NULL;
}

/*---------------------------------------------------------------------------
  The LSA policy the ACEs are named through -- XP 0x77CD5C65: on the server
  the caller named, else on a controller of the machine's own domain, else
  on this machine; when the first choice cannot be opened, this machine
  (unless this machine was the first choice). The answer is the last
  attempt's, as an HRESULT.
---------------------------------------------------------------------------*/
static HRESULT ExaOpenPolicy(LPCWSTR serverName, HANDLE *policy)
{
    EXA_LSA_OBJECT_ATTRIBUTES attributes;
    EXA_LSA_UNICODE_STRING    systemName;
    WCHAR    controllerName[EXA_MAX_PATH];
    WCHAR    domainDnsName[EXA_MAX_PATH];
    BOOL     localFirst = FALSE;
    NTSTATUS status;
    ULONG    error;
    BYTE    *clear;
    DWORD    index;

    clear = (BYTE *)&attributes;                 /* XP zeroes all of it, Length too */
    for (index = 0; index < sizeof(attributes); index++)
        clear[index] = 0;
    systemName.Length = 0;
    systemName.MaximumLength = 0;
    systemName.Buffer = NULL;

    if (serverName == NULL) {
        if (GetDomainDNSNameForDomain(NULL, FALSE, FALSE, controllerName, domainDnsName) != EXA_S_OK)
            localFirst = TRUE;
        else
            serverName = controllerName;
    }
    if (serverName != NULL) {
        systemName.Length = (USHORT)(wcslen(serverName) * sizeof(WCHAR));
        systemName.MaximumLength = systemName.Length;
        systemName.Buffer = (WCHAR *)serverName;
    }
    status = LsaOpenPolicy(&systemName, &attributes, EXA_POLICY_LOOKUP_NAMES, policy);
    if (status == 0)
        return EXA_S_OK;
    if (!localFirst) {
        systemName.Length = 0;
        systemName.MaximumLength = 0;
        systemName.Buffer = NULL;
        status = LsaOpenPolicy(&systemName, &attributes, EXA_POLICY_LOOKUP_NAMES, policy);
    }
    error = LsaNtStatusToWinError(status);
    return EXA_HRESULT_FROM_ERROR(error);
}

/*---------------------------------------------------------------------------
  One ACE's name from LsaLookupSids' answer -- XP 0x77CD5DBD:
    a domain SID          the domain's name;
    a well-known group    its name alone when it has no domain (Everyone),
                          else "DOMAIN\name";
    invalid or unknown    no name (the ACE then gets the SID's text);
    anything else         "DOMAIN\name", or the name alone when the domain's
                          name is empty.
  No answer at all (the lookup failed) is E_FAIL and no name.

  XP defect: XP refuses a domain index only when it is ABOVE the number of
  domains, and would read one entry past the list for an index equal to it;
  the LSA never answers so, and here an equal index is refused too.
---------------------------------------------------------------------------*/
static HRESULT ExaNameFromLookup(DWORD aceIndex, const EXA_LSA_REFERENCED_DOMAIN_LIST *domains,
                                 const EXA_LSA_TRANSLATED_NAME *names, WCHAR **name)
{
    const EXA_LSA_TRANSLATED_NAME *entry;
    BOOL   domainOnly = FALSE;       /* SidTypeDomain: the domain is the name */
    BOOL   withoutDomain = FALSE;    /* a well-known group outside any domain */
    DWORD  nameBytes = 0;            /* the name's room, its terminator included */
    WCHAR *text = NULL;
    WCHAR *destination;

    *name = NULL;
    if (names == NULL)
        return EXA_E_FAIL;
    entry = &names[aceIndex];

    if (entry->Use == EXA_SID_TYPE_DOMAIN) {
        domainOnly = TRUE;
    } else {
        if (entry->Use == EXA_SID_TYPE_WELL_KNOWN_GROUP) {
            if (entry->DomainIndex < 0)
                withoutDomain = TRUE;
        } else if (entry->Use == EXA_SID_TYPE_INVALID || entry->Use == EXA_SID_TYPE_UNKNOWN) {
            return EXA_S_OK;
        }
        nameBytes = entry->Name.Length + sizeof(WCHAR);
    }

    if (!withoutDomain) {
        const EXA_LSA_UNICODE_STRING *domainName;
        DWORD domainIndex = (DWORD)entry->DomainIndex;

        if (domains == NULL || domainIndex >= domains->Entries)
            return EXA_E_FAIL;
        domainName = &domains->Domains[domainIndex].Name;
        if (domainName->Length != 0) {
            text = (WCHAR *)AllocADsMem(domainName->Length + sizeof(WCHAR) + nameBytes);
            if (text == NULL)
                return EXA_E_OUTOFMEMORY;
            ExaCopyBytes(text, domainName->Buffer, domainName->Length);
        }
        if (domainOnly) {
            *name = text;
            return EXA_S_OK;
        }
    }

    if (withoutDomain || text == NULL || wcslen(text) == 0) {
        /* XP leaks a domain copy whose text is empty here; freed instead. */
        if (text != NULL)
            FreeADsMem(text);
        text = (WCHAR *)AllocADsMem(nameBytes);
        if (text == NULL)
            return EXA_E_OUTOFMEMORY;
        destination = text;
    } else {
        wcscat(text, L"\\");
        destination = text + wcslen(text);
    }
    ExaCopyBytes(destination, entry->Name.Buffer, entry->Name.Length);
    *name = text;
    return EXA_S_OK;
}

/*---------------------------------------------------------------------------
  The SID's text when the LSA gave no name -- XP 0x77CD5F1A on the Active
  Directory path: ConvertSidToString's "S-1-..." in ADSI's allocator.
---------------------------------------------------------------------------*/
static HRESULT ExaSidText(PSID sid, WCHAR **name)
{
    WCHAR sidText[EXA_MAX_PATH];
    HRESULT status;

    status = ConvertSidToString(sid, sidText);
    if (status < 0)
        return status;
    *name = AllocADsStr(sidText);
    return *name != NULL ? EXA_S_OK : EXA_E_OUTOFMEMORY;
}

/*---------------------------------------------------------------------------
  One ACE as a new AccessControlEntry -- XP 0x77CD62D7. The values are put
  in XP's order: AccessMask, AceFlags, AceType, Flags (0 for an ACE that is
  not an object ACE), the GUID texts the Flags announce, Trustee -- the
  LSA's name, else the SID's text, else "Unknown Trustee". XP then hands
  the SID to its private ACE interface, which Windows 2000's object does
  not have (asked for as XP asks; refused, nothing more happens). Only the
  Trustee's answer decides the result.
---------------------------------------------------------------------------*/
static HRESULT ExaEntryFromAce(WCHAR *lsaName, const BYTE *ace, EXA_VARIANT *result)
{
    EXA_ACCESS_CONTROL_ENTRY *entry = NULL;
    EXA_ACE_PRIVATE          *privateEntry = NULL;
    EXA_DISPATCH             *dispatch = NULL;
    BYTE     aceType = ace[0];
    BYTE     aceFlags = ace[1];
    DWORD    accessMask = *(const DWORD *)(ace + 4);
    DWORD    objectFlags = 0;
    BSTR     objectTypeText = NULL;
    BSTR     inheritedObjectTypeText = NULL;
    PSID     sid = NULL;
    DWORD    sidLength = 0;
    WCHAR   *fallbackName = NULL;
    WCHAR   *trustee;
    HRESULT  status;

    VariantInit(result);
    status = CoCreateInstance(&ExaClsidAccessControlEntry, NULL, EXA_CLSCTX_INPROC_SERVER,
                              &ExaIidAccessControlEntry, (void **)&entry);
    if (status < 0)
        goto done;

    if (aceType < EXA_ACCESS_ALLOWED_COMPOUND_ACE_TYPE) {
        sid = (PSID)(ace + 8);
    } else if (aceType > EXA_ACCESS_ALLOWED_COMPOUND_ACE_TYPE &&
               aceType <= EXA_SYSTEM_ALARM_OBJECT_ACE_TYPE) {
        const BYTE *cursor = ace + 12;
        EXA_GUID guid;
        objectFlags = *(const DWORD *)(ace + 8);
        if (objectFlags & EXA_ACE_OBJECT_TYPE_PRESENT) {
            guid = *(const EXA_GUID *)cursor;
            status = ExaGuidToBstr(&guid, &objectTypeText);
            if (status < 0)
                goto done;
            cursor += sizeof(EXA_GUID);
        }
        if (objectFlags & EXA_ACE_INHERITED_OBJECT_TYPE_PRESENT) {
            guid = *(const EXA_GUID *)cursor;
            status = ExaGuidToBstr(&guid, &inheritedObjectTypeText);
            if (status < 0)
                goto done;
            cursor += sizeof(EXA_GUID);
        }
        sid = (PSID)cursor;
    }
    if (sid != NULL) {
        DWORD error;
        SetLastError(0);
        sidLength = GetLengthSid(sid);
        error = GetLastError();
        if (error != 0) {
            status = EXA_HRESULT_FROM_ERROR(error);
            if (status < 0)
                goto done;
        }
    }

    if (lsaName == NULL)
        status = ExaSidText(sid, &fallbackName);
    if (status < 0) {
        fallbackName = AllocADsStr(L"Unknown Trustee");
        if (fallbackName == NULL) {
            status = EXA_E_OUTOFMEMORY;
            goto done;
        }
    }

    /* XP ignores what these puts answer. */
    entry->lpVtbl->put_AccessMask(entry, (LONG)accessMask);
    entry->lpVtbl->put_AceFlags(entry, aceFlags);
    entry->lpVtbl->put_AceType(entry, aceType);
    entry->lpVtbl->put_Flags(entry, (LONG)objectFlags);
    if (objectFlags & EXA_ACE_OBJECT_TYPE_PRESENT)
        entry->lpVtbl->put_ObjectType(entry, objectTypeText);
    if (objectFlags & EXA_ACE_INHERITED_OBJECT_TYPE_PRESENT)
        entry->lpVtbl->put_InheritedObjectType(entry, inheritedObjectTypeText);
    /* ADSI's objects copy the trustee by its terminator; XP passes ADSI's
       plain string, as here. */
    trustee = lsaName != NULL ? lsaName : fallbackName;
    status = entry->lpVtbl->put_Trustee(entry, (BSTR)trustee);
    if (status < 0)
        goto done;
    if (sid != NULL &&
        entry->lpVtbl->QueryInterface(entry, &ExaIidAcePrivate, (void **)&privateEntry) >= 0)
        privateEntry->lpVtbl->putSid(privateEntry, sid, sidLength);
    if (entry->lpVtbl->QueryInterface(entry, &ExaIidIDispatch, (void **)&dispatch) >= 0) {
        result->vt = EXA_VT_DISPATCH;
        result->value.dispatch = dispatch;
    }

done:
    if (fallbackName != NULL)
        FreeADsStr(fallbackName);
    if (entry != NULL)
        entry->lpVtbl->Release(entry);
    if (privateEntry != NULL)
        privateEntry->lpVtbl->Release(privateEntry);
    if (objectTypeText != NULL)
        SysFreeString(objectTypeText);
    if (inheritedObjectTypeText != NULL)
        SysFreeString(inheritedObjectTypeText);
    return status;
}

/*---------------------------------------------------------------------------
  An ACL as a new AccessControlList -- XP 0x77CD6595: every ACE's SID
  collected first (an ACE without one -- compound, unknown type -- fails
  the whole ACL with E_FAIL), all of them named in one LsaLookupSids (whose
  own answer XP does not look at: what it could not name gets the SID's
  text), then one AccessControlEntry per ACE added in the ACL's order, and
  last the list's AclRevision and AceCount (the number added).
---------------------------------------------------------------------------*/
static HRESULT ExaAclToList(LPCWSTR serverName, EXA_ACL *acl, EXA_VARIANT *result)
{
    EXA_ACL_SIZE_INFORMATION        sizeInformation = { 0, 0, 0 };
    DWORD                           aclRevision = 0;
    EXA_ACCESS_CONTROL_LIST        *list = NULL;
    EXA_DISPATCH                   *dispatch = NULL;
    PSID                           *sids = NULL;
    HANDLE                          policy = NULL;
    EXA_LSA_REFERENCED_DOMAIN_LIST *domains = NULL;
    EXA_LSA_TRANSLATED_NAME        *names = NULL;
    WCHAR                          *lsaName = NULL;
    void                           *ace;
    DWORD                           aceCount;
    DWORD                           added = 0;
    DWORD                           index;
    HRESULT                         status = EXA_S_OK;

    if (!GetAclInformation(acl, &sizeInformation, sizeof(sizeInformation), ExaAclSizeInformation)) {
        status = EXA_HRESULT_FROM_ERROR(GetLastError());
        if (status < 0)
            goto done;
    }
    if (!GetAclInformation(acl, &aclRevision, sizeof(aclRevision), ExaAclRevisionInformation)) {
        status = EXA_HRESULT_FROM_ERROR(GetLastError());
        if (status < 0)
            goto done;
    }
    aceCount = sizeInformation.AceCount;
    VariantInit(result);
    status = CoCreateInstance(&ExaClsidAccessControlList, NULL, EXA_CLSCTX_INPROC_SERVER,
                              &ExaIidAccessControlList, (void **)&list);
    if (status < 0)
        goto done;

    if (aceCount != 0) {
        sids = (PSID *)AllocADsMem(aceCount * sizeof(PSID));
        if (sids == NULL) {
            status = EXA_E_OUTOFMEMORY;
            goto done;
        }
        for (index = 0; index < aceCount; index++) {
            if (!GetAce(acl, index, &ace)) {
                status = EXA_HRESULT_FROM_ERROR(GetLastError());
                if (status < 0)
                    goto done;
            }
            sids[index] = ExaSidOfAce((const BYTE *)ace);
            if (sids[index] == NULL) {
                status = EXA_E_FAIL;
                goto done;
            }
        }
        status = ExaOpenPolicy(serverName, &policy);
        if (status < 0)
            goto done;
        LsaLookupSids(policy, aceCount, sids, &domains, &names);

        for (index = 0; index < aceCount; index++) {
            EXA_VARIANT entry;

            if (lsaName != NULL) {
                FreeADsStr(lsaName);
                lsaName = NULL;
            }
            if (!GetAce(acl, index, &ace)) {
                status = EXA_HRESULT_FROM_ERROR(GetLastError());
                if (status < 0)
                    goto done;
            }
            ExaNameFromLookup(index, domains, names, &lsaName);   /* XP ignores its answer */
            status = ExaEntryFromAce(lsaName, (const BYTE *)ace, &entry);
            if (status < 0)
                goto done;
            status = list->lpVtbl->AddAce(list, entry.value.dispatch);
            if (status < 0) {
                VariantClear(&entry);
                goto done;
            }
            added++;
            VariantClear(&entry);
        }
    }

    list->lpVtbl->put_AclRevision(list, (LONG)aclRevision);
    list->lpVtbl->put_AceCount(list, (LONG)added);
    status = list->lpVtbl->QueryInterface(list, &ExaIidIDispatch, (void **)&dispatch);
    result->vt = EXA_VT_DISPATCH;                /* XP sets it whatever the answer */
    result->value.dispatch = dispatch;

done:
    if (list != NULL)
        list->lpVtbl->Release(list);
    if (lsaName != NULL)
        FreeADsStr(lsaName);
    if (names != NULL)
        LsaFreeMemory(names);
    if (domains != NULL)
        LsaFreeMemory(domains);
    if (policy != NULL)
        LsaClose(policy);
    if (sids != NULL)
        FreeADsMem(sids);
    return status;
}

/* XP's test after each advapi32 query: the failure's Win32 error as an
   HRESULT; a failure that leaves no error goes on. */
#define EXA_FAIL_UNLESS(succeeded)                               \
    do {                                                         \
        if (!(succeeded)) {                                      \
            status = EXA_HRESULT_FROM_ERROR(GetLastError());     \
            if (status < 0)                                      \
                goto done;                                       \
        }                                                        \
    } while (0)

/*---------------------------------------------------------------------------
  ExaBinaryToSecurityDescriptor -- XP 0x77CD6889.

  The owner and group named (none named when the SD has none), the DACL and
  SACL made into lists (none when the SD has none), then a new
  SecurityDescriptor given, in XP's order, Owner, Group (each only when
  there is one: Windows 2000's object refuses a NULL one, see below),
  Revision, Control (its 16 bits), DiscretionaryAcl and SystemAcl; the
  "defaulted" flags are not given (XP does not give them either). No SD at
  all is E_FAIL.
---------------------------------------------------------------------------*/
HRESULT ExaBinaryToSecurityDescriptor(LPCWSTR serverName, void *binary, EXA_VARIANT *result)
{
    EXA_SECURITY_DESCRIPTOR *descriptor = NULL;
    EXA_DISPATCH            *dispatch = NULL;
    EXA_VARIANT daclList;
    EXA_VARIANT saclList;
    WORD     control = 0;
    DWORD    revision = 0;
    PSID     owner = NULL;
    PSID     group = NULL;
    BOOL     defaulted = FALSE;
    BOOL     daclPresent = FALSE;
    BOOL     saclPresent = FALSE;
    EXA_ACL *dacl = NULL;
    EXA_ACL *sacl = NULL;
    WCHAR   *ownerName = NULL;
    WCHAR   *groupName = NULL;
    HRESULT  status = EXA_S_OK;

    VariantInit(result);
    VariantInit(&daclList);
    daclList.value.dispatch = NULL;
    VariantInit(&saclList);
    saclList.value.dispatch = NULL;
    if (binary == NULL)
        return EXA_E_FAIL;

    EXA_FAIL_UNLESS(GetSecurityDescriptorControl(binary, &control, &revision));
    EXA_FAIL_UNLESS(GetSecurityDescriptorOwner(binary, &owner, &defaulted));
    if (owner != NULL) {
        status = ExaSidToTrustee(serverName, owner, &ownerName);
        if (status < 0)
            goto done;
    }
    EXA_FAIL_UNLESS(GetSecurityDescriptorGroup(binary, &group, &defaulted));
    if (group != NULL) {
        status = ExaSidToTrustee(serverName, group, &groupName);
        if (status < 0)
            goto done;
    }
    EXA_FAIL_UNLESS(GetSecurityDescriptorDacl(binary, &daclPresent, &dacl, &defaulted));
    if (dacl != NULL) {
        status = ExaAclToList(serverName, dacl, &daclList);
        if (status < 0)
            goto done;
    }
    EXA_FAIL_UNLESS(GetSecurityDescriptorSacl(binary, &saclPresent, &sacl, &defaulted));
    if (sacl != NULL) {
        status = ExaAclToList(serverName, sacl, &saclList);
        if (status < 0)
            goto done;
    }

    status = CoCreateInstance(&ExaClsidSecurityDescriptor, NULL, EXA_CLSCTX_INPROC_SERVER,
                              &ExaIidSecurityDescriptor, (void **)&descriptor);
    if (status < 0)
        goto done;
    /* XP passes ADSI's plain strings (the object copies them), and a missing
       owner or group as NULL, which XP's SecurityDescriptor takes. Windows
       2000's refuses a NULL owner (E_FAIL) and a NULL group
       (E_ADS_BAD_PARAMETER) and keeps what it had -- and a new object has
       neither, reading back NULL (probed on Windows 2000) as XP's reads back
       after the NULL put (XP's own conversion, test/adssdtest.c). So a
       missing owner or group is left unset. */
    if (ownerName != NULL) {
        status = descriptor->lpVtbl->put_Owner(descriptor, (BSTR)ownerName);
        if (status < 0)
            goto done;
    }
    if (groupName != NULL) {
        status = descriptor->lpVtbl->put_Group(descriptor, (BSTR)groupName);
        if (status < 0)
            goto done;
    }
    status = descriptor->lpVtbl->put_Revision(descriptor, (LONG)revision);
    if (status < 0)
        goto done;
    status = descriptor->lpVtbl->put_Control(descriptor, (LONG)control);
    if (status < 0)
        goto done;
    status = descriptor->lpVtbl->put_DiscretionaryAcl(descriptor, daclList.value.dispatch);
    if (status < 0)
        goto done;
    status = descriptor->lpVtbl->put_SystemAcl(descriptor, saclList.value.dispatch);
    if (status < 0)
        goto done;
    status = descriptor->lpVtbl->QueryInterface(descriptor, &ExaIidIDispatch, (void **)&dispatch);
    if (status < 0)
        goto done;
    result->vt = EXA_VT_DISPATCH;
    result->value.dispatch = dispatch;

done:
    VariantClear(&saclList);
    VariantClear(&daclList);
    if (ownerName != NULL)
        FreeADsStr(ownerName);
    if (groupName != NULL)
        FreeADsStr(groupName);
    if (descriptor != NULL)
        descriptor->lpVtbl->Release(descriptor);
    return status;
}
