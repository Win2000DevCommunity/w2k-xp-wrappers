/*===========================================================================
  adssdtest.c -- on-target test of Windows XP's activeds.dll exports #29
                 BinarySDToSecurityDescriptor and #30
                 SecurityDescriptorToBinarySD (activeds.dll -> ExAds on
                 Windows 2000 + ExWrapper, modules/exads/).

  The same program runs on Windows XP SP3, where both are activeds' own, and
  on Windows 2000 + ExWrapper. Every case is reduced to a text (a "dump": the
  HRESULT and the whole result -- the security descriptor's bytes, or every
  property of the ADSI objects made); the dump's FNV-1a hash is compared
  with the one Windows XP SP3 gave (test/adssd_xp.h). All dumps also go to
  the file named on the command line, so two systems' runs can be compared
  line by line.

  The dumps do not depend on the language or the machine: trustee NAMES
  are written as the well-known SID they name on this machine ("{S-1-5-32-
  544}" for BUILTIN\Administrators or VORDEFINIERT\Administratoren), and
  only well-known SIDs end up in a descriptor's bytes. The one case that
  needs a machine account compares SIDs, not bytes.

  The cases:
    exports            #29 and #30 by name and by ordinal: one address each
    tobin-*            ADSI objects made with the system's own classes,
                       turned into a binary SD: owner/group/DACL/SACL, the
                       canonical order, object ACEs (with and without
                       their GUIDs), the defaulted flags, the revision and
                       control bits, trustees written as SIDs, names no one
                       knows, built-in groups only a domain controller has,
                       ACE types the conversion refuses, a VARIANT that is
                       no object
    toobj-*            binary SDs turned into ADSI objects: names from the
                       LSA, SIDs no one can name, a domain's SID, object
                       ACEs, NULL / empty / absent ACLs, a compound ACE, an
                       absolute SD, no SD at all
    roundtrip-*        #29 then #30 gives the canonical form of the input

  Usage:  ADSSDT.EXE <dump file>
  Output (console and COM1): "ADSSD: PASS|FAIL <case> hr=<HRESULT> hash=<h>",
  "ADSSD: CASE <case> hash=<h>" where no Windows XP hash is recorded yet,
  then "ADSSD: RESULT pass=<n> fail=<m>". The exit code is the failures.
===========================================================================*/
#include "../modules/exads/exads_private.h"   /* the ADSI interfaces and security structures */
#include "adssd_xp.h"                          /* the hashes Windows XP SP3 gave */

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) SIZE_T  WINAPI VirtualQuery(LPCVOID, MEMORY_BASIC_INFORMATION *, SIZE_T);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) BOOL    WINAPI GetComputerNameW(LPWSTR, DWORD *);
__declspec(dllimport) HRESULT WINAPI CoInitialize(void *);
__declspec(dllimport) VOID    WINAPI CoUninitialize(void);
__declspec(dllimport) BOOL    WINAPI EqualSid(PSID, PSID);

#define GENERIC_WRITE_       0x40000000UL
#define CREATE_ALWAYS_       2UL
#define OPEN_EXISTING_       3UL
#define ACL_REVISION_        2
#define ACL_REVISION_DS_     4

typedef HRESULT (WINAPI *PFN_BinarySDToSecurityDescriptor)(void *securityDescriptor, EXA_VARIANT *result,
                                                          LPCWSTR serverName, LPCWSTR userName,
                                                          LPCWSTR password, DWORD flags);
typedef HRESULT (WINAPI *PFN_SecurityDescriptorToBinarySD)(EXA_VARIANT securityDescriptor, void **binary,
                                                          DWORD *binaryLength, LPCWSTR serverName,
                                                          LPCWSTR userName, LPCWSTR password, DWORD flags);

static PFN_BinarySDToSecurityDescriptor g_binaryToObject;
static PFN_SecurityDescriptorToBinarySD g_objectToBinary;

/* The IDs the shared header declares (ExAds defines them in exads.c). */
const EXA_GUID ExaIidIUnknown =
    { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
const EXA_GUID ExaIidIDispatch =
    { 0x00020400, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
const EXA_GUID ExaIidIEnumVariant =
    { 0x00020404, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
const EXA_GUID ExaIidSecurityDescriptor =
    { 0xB8C787CA, 0x9BDD, 0x11D0, { 0x85, 0x2C, 0x00, 0xC0, 0x4F, 0xD8, 0xD5, 0x03 } };
const EXA_GUID ExaIidAccessControlList =
    { 0xB7EE91CC, 0x9BDD, 0x11D0, { 0x85, 0x2C, 0x00, 0xC0, 0x4F, 0xD8, 0xD5, 0x03 } };
const EXA_GUID ExaIidAccessControlEntry =
    { 0xB4F3A14C, 0x9BDD, 0x11D0, { 0x85, 0x2C, 0x00, 0xC0, 0x4F, 0xD8, 0xD5, 0x03 } };
const EXA_GUID ExaIidAcePrivate =
    { 0xFD145DF2, 0xFD96, 0x4135, { 0x9B, 0x22, 0x68, 0xFF, 0x0F, 0x6B, 0xF5, 0xBB } };
const EXA_GUID ExaClsidSecurityDescriptor =
    { 0xB958F73C, 0x9BDD, 0x11D0, { 0x85, 0x2C, 0x00, 0xC0, 0x4F, 0xD8, 0xD5, 0x03 } };
const EXA_GUID ExaClsidAccessControlList =
    { 0xB85EA052, 0x9BDD, 0x11D0, { 0x85, 0x2C, 0x00, 0xC0, 0x4F, 0xD8, 0xD5, 0x03 } };
const EXA_GUID ExaClsidAccessControlEntry =
    { 0xB75AC000, 0x9BDD, 0x11D0, { 0x85, 0x2C, 0x00, 0xC0, 0x4F, 0xD8, 0xD5, 0x03 } };

/* Two directory GUIDs for the object ACEs (Active Directory's "user" class
   and its "member" attribute; any GUID serves). */
static const WCHAR kUserClassGuid[]  = L"{BF967ABA-0DE6-11D0-A285-00AA003049E2}";
static const WCHAR kMemberAttrGuid[] = L"{BF9679C0-0DE6-11D0-A285-00AA003049E2}";

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime). The serial port is
  opened per line and closed again, never held (see aesprovtest.c).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   200
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;
static HANDLE g_dumpFile = INVALID_HANDLE_VALUE;

static void WriteSerialLine(void)
{
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(L"COM1", GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, index;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), text, length, &written, NULL);
    for (index = 0; index < length; index++) {
        g_serialLine[g_serialLineLength++] = text[index];
        if (text[index] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void HexText(DWORD value, char text[11])
{
    static const char digits[] = "0123456789ABCDEF";
    int index;
    text[0] = '0'; text[1] = 'x'; text[10] = 0;
    for (index = 9; index >= 2; index--) { text[index] = digits[value & 15]; value >>= 4; }
}

static void EmitHex(DWORD value)
{
    char text[11];
    HexText(value, text);
    Emit(text);
}

static void EmitDecimal(DWORD value)
{
    char text[12];
    int position = 11;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void EmitWide(const WCHAR *text)
{
    char unit[2] = { 0, 0 };
    for (; text != NULL && *text != 0; text++) {
        unit[0] = (*text >= 0x20 && *text < 0x7F) ? (char)*text : '?';
        Emit(unit);
    }
}

/*---------------------------------------------------------------------------
  The dump: one case's result as text, hashed and written to the dump file.
---------------------------------------------------------------------------*/
#define DUMP_CAPACITY 16384
static char  g_dump[DUMP_CAPACITY];
static DWORD g_dumpLength;

static void DumpText(const char *text)
{
    while (*text != 0 && g_dumpLength < DUMP_CAPACITY - 1)
        g_dump[g_dumpLength++] = *text++;
}

static void DumpHex(DWORD value)
{
    char text[11];
    HexText(value, text);
    DumpText(text);
}

static void DumpWide(const WCHAR *text)
{
    char unit[2] = { 0, 0 };
    if (text == NULL) { DumpText("(null)"); return; }
    DumpText("\"");
    for (; *text != 0; text++) {
        if (*text >= 0x20 && *text < 0x7F) {
            unit[0] = (char)*text;
            DumpText(unit);
        } else {
            DumpText("\\u");
            DumpHex(*text);
        }
    }
    DumpText("\"");
}

static void DumpBytes(const BYTE *bytes, DWORD count)
{
    static const char digits[] = "0123456789ABCDEF";
    char pair[3] = { 0, 0, 0 };
    DWORD index;
    for (index = 0; index < count; index++) {
        pair[0] = digits[bytes[index] >> 4];
        pair[1] = digits[bytes[index] & 15];
        DumpText(pair);
    }
}

static DWORD DumpHash(void)
{
    DWORD hash = 2166136261UL;                   /* FNV-1a, 32 bits */
    DWORD index;
    for (index = 0; index < g_dumpLength; index++) {
        hash ^= (BYTE)g_dump[index];
        hash *= 16777619UL;
    }
    return hash;
}

/*---------------------------------------------------------------------------
  Trustee names without their language: the well-known SIDs this machine
  names, and the name of each (LookupAccountSidW, "DOMAIN\name" or the name
  alone), so a trustee text can be written as the SID it names.
---------------------------------------------------------------------------*/
static const WCHAR *const kWellKnownSids[] = {
    L"S-1-1-0",      L"S-1-3-0",      L"S-1-3-1",      L"S-1-5-2",      L"S-1-5-4",
    L"S-1-5-7",      L"S-1-5-9",      L"S-1-5-10",     L"S-1-5-11",     L"S-1-5-18",
    L"S-1-5-32-544", L"S-1-5-32-545", L"S-1-5-32-546", L"S-1-5-32-547", L"S-1-5-32-551"
};
#define WELL_KNOWN_COUNT (sizeof(kWellKnownSids) / sizeof(kWellKnownSids[0]))
static WCHAR g_wellKnownNames[WELL_KNOWN_COUNT][300];

static void ConcatWide(WCHAR *destination, const WCHAR *source)
{
    while (*destination != 0) destination++;
    while (*source != 0) *destination++ = *source++;
    *destination = 0;
}

static BOOL SameWide(const WCHAR *first, const WCHAR *second)
{
    if (first == NULL || second == NULL) return first == second;
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}

static void LoadWellKnownNames(void)
{
    DWORD index;
    for (index = 0; index < WELL_KNOWN_COUNT; index++) {
        PSID sid = NULL;
        WCHAR name[128], domain[128];
        DWORD nameLength = 128, domainLength = 128;
        EXA_SID_NAME_USE use;
        g_wellKnownNames[index][0] = 0;
        if (!ConvertStringSidToSidW(kWellKnownSids[index], &sid))
            continue;
        if (LookupAccountSidW(NULL, sid, name, &nameLength, domain, &domainLength, &use)) {
            if (domain[0] != 0) {
                ConcatWide(g_wellKnownNames[index], domain);
                ConcatWide(g_wellKnownNames[index], L"\\");
            }
            ConcatWide(g_wellKnownNames[index], name);
        }
        LocalFree(sid);
    }
}

/* The name of a well-known SID on this machine ("" when it has none). */
static const WCHAR *NameOf(const WCHAR *sidText)
{
    DWORD index;
    for (index = 0; index < WELL_KNOWN_COUNT; index++)
        if (SameWide(kWellKnownSids[index], sidText))
            return g_wellKnownNames[index];
    return L"";
}

static void DumpTrustee(const WCHAR *trustee)
{
    DWORD index;
    if (trustee != NULL && trustee[0] != 0) {
        for (index = 0; index < WELL_KNOWN_COUNT; index++) {
            if (g_wellKnownNames[index][0] != 0 && SameWide(trustee, g_wellKnownNames[index])) {
                DumpText("{");
                DumpWide(kWellKnownSids[index]);
                DumpText("}");
                return;
            }
        }
    }
    DumpWide(trustee);
}

/*---------------------------------------------------------------------------
  Dumping ADSI objects: every property, in a fixed order.
---------------------------------------------------------------------------*/
static void DumpBstrProperty(const char *label, HRESULT status, BSTR value, BOOL isTrustee)
{
    DumpText(label);
    DumpText("=");
    if (status < 0) {
        DumpText("!");
        DumpHex((DWORD)status);
    } else if (isTrustee) {
        DumpTrustee(value);
    } else {
        DumpWide(value);
    }
    DumpText(" ");
    if (value != NULL) SysFreeString(value);
}

static void DumpLongProperty(const char *label, HRESULT status, LONG value)
{
    DumpText(label);
    DumpText("=");
    if (status < 0) DumpText("!");
    DumpHex(status < 0 ? (DWORD)status : (DWORD)value);
    DumpText(" ");
}

static void DumpEntry(EXA_ACCESS_CONTROL_ENTRY *entry)
{
    LONG value = 0;
    BSTR text = NULL;
    HRESULT status;
    DumpText("{");
    status = entry->lpVtbl->get_AceType(entry, &value);      DumpLongProperty("type", status, value);
    status = entry->lpVtbl->get_AceFlags(entry, &value);     DumpLongProperty("flags", status, value);
    status = entry->lpVtbl->get_AccessMask(entry, &value);   DumpLongProperty("mask", status, value);
    status = entry->lpVtbl->get_Flags(entry, &value);        DumpLongProperty("objflags", status, value);
    text = NULL; status = entry->lpVtbl->get_ObjectType(entry, &text);
    DumpBstrProperty("objtype", status, text, FALSE);
    text = NULL; status = entry->lpVtbl->get_InheritedObjectType(entry, &text);
    DumpBstrProperty("inhtype", status, text, FALSE);
    text = NULL; status = entry->lpVtbl->get_Trustee(entry, &text);
    DumpBstrProperty("trustee", status, text, TRUE);
    DumpText("}");
}

static void DumpList(const char *label, EXA_DISPATCH *dispatch)
{
    EXA_ACCESS_CONTROL_LIST *list = NULL;
    EXA_UNKNOWN *unknown = NULL;
    EXA_ENUM_VARIANT *enumerator = NULL;
    LONG value = 0;
    HRESULT status;

    DumpText(label);
    DumpText("=");
    if (dispatch == NULL) { DumpText("none "); return; }
    status = dispatch->lpVtbl->QueryInterface(dispatch, &ExaIidAccessControlList, (void **)&list);
    if (status < 0) { DumpText("!qi"); DumpHex((DWORD)status); DumpText(" "); return; }
    DumpText("[");
    status = list->lpVtbl->get_AclRevision(list, &value);   DumpLongProperty("rev", status, value);
    status = list->lpVtbl->get_AceCount(list, &value);      DumpLongProperty("count", status, value);
    if (list->lpVtbl->get__NewEnum(list, &unknown) >= 0 &&
        unknown->lpVtbl->QueryInterface(unknown, &ExaIidIEnumVariant, (void **)&enumerator) >= 0) {
        for (;;) {
            EXA_VARIANT item;
            ULONG fetched = 0;
            EXA_ACCESS_CONTROL_ENTRY *entry = NULL;
            VariantInit(&item);
            if (enumerator->lpVtbl->Next(enumerator, 1, &item, &fetched) != EXA_S_OK || fetched != 1)
                break;
            if (item.vt == EXA_VT_DISPATCH && item.value.dispatch != NULL &&
                item.value.dispatch->lpVtbl->QueryInterface(item.value.dispatch, &ExaIidAccessControlEntry,
                                                            (void **)&entry) >= 0) {
                DumpEntry(entry);
                entry->lpVtbl->Release(entry);
            } else {
                DumpText("{not-an-entry}");
            }
            VariantClear(&item);
        }
        enumerator->lpVtbl->Release(enumerator);
    }
    if (unknown != NULL) unknown->lpVtbl->Release(unknown);
    list->lpVtbl->Release(list);
    DumpText("] ");
}

static void DumpDescriptorObject(EXA_SECURITY_DESCRIPTOR *descriptor)
{
    LONG value = 0;
    VARIANT_BOOL flag = 0;
    BSTR text = NULL;
    EXA_DISPATCH *acl = NULL;
    HRESULT status;

    status = descriptor->lpVtbl->get_Revision(descriptor, &value);      DumpLongProperty("rev", status, value);
    status = descriptor->lpVtbl->get_Control(descriptor, &value);       DumpLongProperty("control", status, value);
    text = NULL; status = descriptor->lpVtbl->get_Owner(descriptor, &text);
    DumpBstrProperty("owner", status, text, TRUE);
    text = NULL; status = descriptor->lpVtbl->get_Group(descriptor, &text);
    DumpBstrProperty("group", status, text, TRUE);
    status = descriptor->lpVtbl->get_OwnerDefaulted(descriptor, &flag); DumpLongProperty("ownerdef", status, flag);
    status = descriptor->lpVtbl->get_GroupDefaulted(descriptor, &flag); DumpLongProperty("groupdef", status, flag);
    status = descriptor->lpVtbl->get_DaclDefaulted(descriptor, &flag);  DumpLongProperty("dacldef", status, flag);
    status = descriptor->lpVtbl->get_SaclDefaulted(descriptor, &flag);  DumpLongProperty("sacldef", status, flag);
    acl = NULL; status = descriptor->lpVtbl->get_DiscretionaryAcl(descriptor, &acl);
    if (status < 0) { DumpLongProperty("dacl", status, 0); } else { DumpList("dacl", acl); }
    if (acl != NULL) acl->lpVtbl->Release(acl);
    acl = NULL; status = descriptor->lpVtbl->get_SystemAcl(descriptor, &acl);
    if (status < 0) { DumpLongProperty("sacl", status, 0); } else { DumpList("sacl", acl); }
    if (acl != NULL) acl->lpVtbl->Release(acl);
}

/*---------------------------------------------------------------------------
  Making ADSI objects with the system's own classes.
---------------------------------------------------------------------------*/
static void PutBstr(HRESULT (WINAPI *put)(EXA_ACCESS_CONTROL_ENTRY *, BSTR), EXA_ACCESS_CONTROL_ENTRY *entry,
                    const WCHAR *text)
{
    BSTR value;
    if (text == NULL) return;
    value = SysAllocString(text);
    put(entry, value);
    SysFreeString(value);
}

/* A new AccessControlEntry (as IDispatch, for AddAce); NULL GUID texts are
   left unset. */
static EXA_DISPATCH *NewEntry(LONG type, LONG aceFlags, LONG mask, LONG objectFlags, const WCHAR *objectType,
                              const WCHAR *inheritedType, const WCHAR *trustee)
{
    EXA_ACCESS_CONTROL_ENTRY *entry = NULL;
    EXA_DISPATCH *dispatch = NULL;
    if (CoCreateInstance(&ExaClsidAccessControlEntry, NULL, EXA_CLSCTX_INPROC_SERVER, &ExaIidAccessControlEntry,
                         (void **)&entry) < 0)
        return NULL;
    entry->lpVtbl->put_AceType(entry, type);
    entry->lpVtbl->put_AceFlags(entry, aceFlags);
    entry->lpVtbl->put_AccessMask(entry, mask);
    entry->lpVtbl->put_Flags(entry, objectFlags);
    PutBstr(entry->lpVtbl->put_ObjectType, entry, objectType);
    PutBstr(entry->lpVtbl->put_InheritedObjectType, entry, inheritedType);
    PutBstr(entry->lpVtbl->put_Trustee, entry, trustee);
    entry->lpVtbl->QueryInterface(entry, &ExaIidIDispatch, (void **)&dispatch);
    entry->lpVtbl->Release(entry);
    return dispatch;
}

static EXA_ACCESS_CONTROL_LIST *NewList(LONG revision)
{
    EXA_ACCESS_CONTROL_LIST *list = NULL;
    if (CoCreateInstance(&ExaClsidAccessControlList, NULL, EXA_CLSCTX_INPROC_SERVER, &ExaIidAccessControlList,
                         (void **)&list) < 0)
        return NULL;
    list->lpVtbl->put_AclRevision(list, revision);
    return list;
}

static void AddEntry(EXA_ACCESS_CONTROL_LIST *list, EXA_DISPATCH *entry)
{
    if (list == NULL || entry == NULL) return;
    list->lpVtbl->AddAce(list, entry);
    entry->lpVtbl->Release(entry);
}

static EXA_SECURITY_DESCRIPTOR *NewDescriptor(LONG revision, LONG control)
{
    EXA_SECURITY_DESCRIPTOR *descriptor = NULL;
    if (CoCreateInstance(&ExaClsidSecurityDescriptor, NULL, EXA_CLSCTX_INPROC_SERVER, &ExaIidSecurityDescriptor,
                         (void **)&descriptor) < 0)
        return NULL;
    descriptor->lpVtbl->put_Revision(descriptor, revision);
    descriptor->lpVtbl->put_Control(descriptor, control);
    return descriptor;
}

static void SetOwnerGroup(EXA_SECURITY_DESCRIPTOR *descriptor, const WCHAR *owner, BOOL ownerDefaulted,
                          const WCHAR *group, BOOL groupDefaulted)
{
    BSTR value;
    if (owner != NULL) {
        value = SysAllocString(owner);
        descriptor->lpVtbl->put_Owner(descriptor, value);
        SysFreeString(value);
    }
    descriptor->lpVtbl->put_OwnerDefaulted(descriptor, ownerDefaulted ? -1 : 0);
    if (group != NULL) {
        value = SysAllocString(group);
        descriptor->lpVtbl->put_Group(descriptor, value);
        SysFreeString(value);
    }
    descriptor->lpVtbl->put_GroupDefaulted(descriptor, groupDefaulted ? -1 : 0);
}

static void SetAcls(EXA_SECURITY_DESCRIPTOR *descriptor, EXA_ACCESS_CONTROL_LIST *dacl, BOOL daclDefaulted,
                    EXA_ACCESS_CONTROL_LIST *sacl, BOOL saclDefaulted)
{
    EXA_DISPATCH *dispatch = NULL;
    if (dacl != NULL && dacl->lpVtbl->QueryInterface(dacl, &ExaIidIDispatch, (void **)&dispatch) >= 0) {
        descriptor->lpVtbl->put_DiscretionaryAcl(descriptor, dispatch);
        dispatch->lpVtbl->Release(dispatch);
    }
    descriptor->lpVtbl->put_DaclDefaulted(descriptor, daclDefaulted ? -1 : 0);
    dispatch = NULL;
    if (sacl != NULL && sacl->lpVtbl->QueryInterface(sacl, &ExaIidIDispatch, (void **)&dispatch) >= 0) {
        descriptor->lpVtbl->put_SystemAcl(descriptor, dispatch);
        dispatch->lpVtbl->Release(dispatch);
    }
    if (dacl != NULL) dacl->lpVtbl->Release(dacl);
    if (sacl != NULL) sacl->lpVtbl->Release(sacl);
}

/* #30 on an object; the dump: HRESULT, length and the descriptor's bytes. */
static HRESULT ObjectToBinary(EXA_SECURITY_DESCRIPTOR *descriptor, void **binary, DWORD *length)
{
    EXA_VARIANT value;
    EXA_DISPATCH *dispatch = NULL;
    HRESULT status;
    *binary = NULL;
    *length = 0;
    VariantInit(&value);
    if (descriptor != NULL)
        descriptor->lpVtbl->QueryInterface(descriptor, &ExaIidIDispatch, (void **)&dispatch);
    value.vt = EXA_VT_DISPATCH;
    value.value.dispatch = dispatch;
    status = g_objectToBinary(value, binary, length, NULL, NULL, NULL, 0);
    if (dispatch != NULL) dispatch->lpVtbl->Release(dispatch);
    return status;
}

static HRESULT DumpObjectToBinary(EXA_SECURITY_DESCRIPTOR *descriptor)
{
    void *binary = NULL;
    DWORD length = 0;
    HRESULT status = ObjectToBinary(descriptor, &binary, &length);
    DumpText("hr="); DumpHex((DWORD)status);
    DumpText(" len="); DumpHex(length);
    DumpText(" sd=");
    if (binary != NULL) {
        DumpBytes((const BYTE *)binary, length);
        FreeADsMem(binary);
    } else {
        DumpText("(null)");
    }
    if (descriptor != NULL) descriptor->lpVtbl->Release(descriptor);
    return status;
}

/* #29 on a binary SD; the dump: HRESULT, the VARIANT's type, the object. */
static HRESULT DumpBinaryToObject(void *binary)
{
    EXA_VARIANT value;
    EXA_SECURITY_DESCRIPTOR *descriptor = NULL;
    HRESULT status;
    VariantInit(&value);
    value.value.dispatch = NULL;
    status = g_binaryToObject(binary, &value, NULL, NULL, NULL, 0);
    DumpText("hr="); DumpHex((DWORD)status);
    DumpText(" vt="); DumpHex(value.vt);
    DumpText(" ");
    if (value.vt == EXA_VT_DISPATCH && value.value.dispatch != NULL &&
        value.value.dispatch->lpVtbl->QueryInterface(value.value.dispatch, &ExaIidSecurityDescriptor,
                                                     (void **)&descriptor) >= 0) {
        DumpDescriptorObject(descriptor);
        descriptor->lpVtbl->Release(descriptor);
    }
    VariantClear(&value);
    return status;
}

/*---------------------------------------------------------------------------
  Making binary security descriptors from SID texts.
---------------------------------------------------------------------------*/
static BYTE g_sdBuffer[4096];
static BYTE g_aclBuffers[2][1024];

static PSID SidOf(const WCHAR *text)
{
    PSID sid = NULL;
    ConvertStringSidToSidW(text, &sid);
    return sid;                                  /* LocalFree'd by the caller */
}

/* An ACE of types 0..3 (header, mask, SID) appended to acl. */
static void AppendAce(EXA_ACL *acl, BYTE type, BYTE flags, DWORD mask, const WCHAR *sidText)
{
    BYTE ace[96];
    PSID sid = SidOf(sidText);
    DWORD sidLength = GetLengthSid(sid);
    DWORD size = 8 + sidLength;
    ace[0] = type; ace[1] = flags; *(WORD *)(ace + 2) = (WORD)size; *(DWORD *)(ace + 4) = mask;
    ExaCopyBytes(ace + 8, sid, sidLength);
    AddAce(acl, acl->AclRevision, 0xFFFFFFFF, ace, size);
    LocalFree(sid);
}

/* An object ACE (types 5..8) with the GUIDs objectFlags announces. */
static void AppendObjectAce(EXA_ACL *acl, BYTE type, BYTE flags, DWORD mask, DWORD objectFlags,
                            const WCHAR *objectType, const WCHAR *inheritedType, const WCHAR *sidText)
{
    BYTE ace[128];
    EXA_GUID guid;
    PSID sid = SidOf(sidText);
    DWORD sidLength = GetLengthSid(sid);
    DWORD size = 12;
    ace[0] = type; ace[1] = flags; *(DWORD *)(ace + 4) = mask; *(DWORD *)(ace + 8) = objectFlags;
    if (objectFlags & 1) { CLSIDFromString(objectType, &guid); ExaCopyBytes(ace + size, &guid, 16); size += 16; }
    if (objectFlags & 2) { CLSIDFromString(inheritedType, &guid); ExaCopyBytes(ace + size, &guid, 16); size += 16; }
    ExaCopyBytes(ace + size, sid, sidLength);
    size += sidLength;
    *(WORD *)(ace + 2) = (WORD)size;
    AddAce(acl, acl->AclRevision, 0xFFFFFFFF, ace, size);
    LocalFree(sid);
}

static EXA_ACL *NewAcl(int which, DWORD revision)
{
    EXA_ACL *acl = (EXA_ACL *)g_aclBuffers[which];
    InitializeAcl(acl, sizeof(g_aclBuffers[which]), revision);
    return acl;
}

/* A self-relative SD from an absolute one (owner/group texts may be NULL). */
static void *MakeDescriptor(const WCHAR *ownerText, const WCHAR *groupText, BOOL daclPresent, EXA_ACL *dacl,
                            BOOL saclPresent, EXA_ACL *sacl, WORD controlBits)
{
    BYTE absolute[EXA_SECURITY_DESCRIPTOR_MIN_LENGTH];
    PSID owner = ownerText != NULL ? SidOf(ownerText) : NULL;
    PSID group = groupText != NULL ? SidOf(groupText) : NULL;
    DWORD length = sizeof(g_sdBuffer);
    InitializeSecurityDescriptor(absolute, 1);
    SetSecurityDescriptorOwner(absolute, owner, FALSE);
    SetSecurityDescriptorGroup(absolute, group, FALSE);
    SetSecurityDescriptorDacl(absolute, daclPresent, dacl, FALSE);
    SetSecurityDescriptorSacl(absolute, saclPresent, sacl, FALSE);
    if (controlBits != 0)
        SetSecurityDescriptorControl(absolute, controlBits, controlBits);
    MakeSelfRelativeSD(absolute, g_sdBuffer, &length);
    if (owner != NULL) LocalFree(owner);
    if (group != NULL) LocalFree(group);
    return g_sdBuffer;
}

/*---------------------------------------------------------------------------
  The cases.
---------------------------------------------------------------------------*/
static WCHAR g_builtinDomainName[100];           /* activeds' own "BUILTIN" */
static WCHAR g_accountOperatorsName[100];        /* and "Account Operators" */

static void TrusteeName(WCHAR *buffer, const WCHAR *domain, const WCHAR *account)
{
    buffer[0] = 0;
    ConcatWide(buffer, domain);
    ConcatWide(buffer, L"\\");
    ConcatWide(buffer, account);
}

/* An owner, a group and a DACL of plain ACEs. */
static void CaseToBinaryBasic(void)
{
    EXA_SECURITY_DESCRIPTOR *descriptor = NewDescriptor(1, 0);
    EXA_ACCESS_CONTROL_LIST *dacl = NewList(ACL_REVISION_);
    SetOwnerGroup(descriptor, NameOf(L"S-1-5-32-544"), FALSE, NameOf(L"S-1-5-18"), FALSE);
    AddEntry(dacl, NewEntry(0, 0, 0x120089, 0, NULL, NULL, NameOf(L"S-1-1-0")));
    AddEntry(dacl, NewEntry(0, 0, 0x1F01FF, 0, NULL, NULL, NameOf(L"S-1-5-32-544")));
    AddEntry(dacl, NewEntry(1, 0, 0x00010000, 0, NULL, NULL, NameOf(L"S-1-5-11")));
    SetAcls(descriptor, dacl, FALSE, NULL, FALSE);
    DumpObjectToBinary(descriptor);
}

/* Every class out of order: XP writes them in canonical order. */
static void CaseToBinaryCanonical(void)
{
    EXA_SECURITY_DESCRIPTOR *descriptor = NewDescriptor(1, 0);
    EXA_ACCESS_CONTROL_LIST *dacl = NewList(ACL_REVISION_DS_);
    SetOwnerGroup(descriptor, NameOf(L"S-1-5-32-544"), FALSE, NULL, FALSE);
    AddEntry(dacl, NewEntry(0, 0x10, 0x1, 0, NULL, NULL, NameOf(L"S-1-5-32-545")));      /* inherited allow */
    AddEntry(dacl, NewEntry(0, 0, 0x2, 0, NULL, NULL, NameOf(L"S-1-1-0")));             /* allow */
    AddEntry(dacl, NewEntry(5, 0, 0x10, 1, kUserClassGuid, NULL, NameOf(L"S-1-5-11"))); /* allow object */
    AddEntry(dacl, NewEntry(1, 0x10, 0x4, 0, NULL, NULL, NameOf(L"S-1-5-18")));          /* inherited deny */
    AddEntry(dacl, NewEntry(6, 0, 0x20, 2, NULL, kUserClassGuid, NameOf(L"S-1-5-32-544")));/* deny object */
    AddEntry(dacl, NewEntry(1, 0, 0x8, 0, NULL, NULL, NameOf(L"S-1-5-4")));              /* deny */
    AddEntry(dacl, NewEntry(2, 0x40, 0x40, 0, NULL, NULL, NameOf(L"S-1-5-32-545")));     /* audit (in a DACL) */
    AddEntry(dacl, NewEntry(5, 0x12, 0x80, 3, kUserClassGuid, kMemberAttrGuid, NameOf(L"S-1-5-2")));
    AddEntry(dacl, NewEntry(0, 0, 0x100, 0, NULL, NULL, NameOf(L"S-1-5-7")));            /* allow, last */
    SetAcls(descriptor, dacl, FALSE, NULL, FALSE);
    DumpObjectToBinary(descriptor);
}

/* Object ACEs with both GUIDs, one, the other, none. */
static void CaseToBinaryObjectAces(void)
{
    EXA_SECURITY_DESCRIPTOR *descriptor = NewDescriptor(1, 0);
    EXA_ACCESS_CONTROL_LIST *dacl = NewList(ACL_REVISION_DS_);
    AddEntry(dacl, NewEntry(5, 0, 0x30, 3, kUserClassGuid, kMemberAttrGuid, NameOf(L"S-1-5-11")));
    AddEntry(dacl, NewEntry(5, 0, 0x30, 1, kUserClassGuid, NULL, NameOf(L"S-1-5-11")));
    AddEntry(dacl, NewEntry(5, 0, 0x30, 2, NULL, kMemberAttrGuid, NameOf(L"S-1-5-11")));
    AddEntry(dacl, NewEntry(5, 0, 0x30, 0, NULL, NULL, NameOf(L"S-1-5-11")));
    SetAcls(descriptor, dacl, FALSE, NULL, FALSE);
    DumpObjectToBinary(descriptor);
}

/* DaclDefaulted and no list: XP gives an EMPTY DACL (nobody allowed). */
static void CaseToBinaryDaclDefaulted(void)
{
    EXA_SECURITY_DESCRIPTOR *descriptor = NewDescriptor(1, 0);
    SetAcls(descriptor, NULL, TRUE, NULL, FALSE);
    DumpObjectToBinary(descriptor);
}

/* Neither list nor DaclDefaulted: no DACL. */
static void CaseToBinaryNoDacl(void)
{
    DumpObjectToBinary(NewDescriptor(1, 0));
}

/* SaclDefaulted, no list: a present, NULL SACL. */
static void CaseToBinarySaclDefaulted(void)
{
    EXA_SECURITY_DESCRIPTOR *descriptor = NewDescriptor(1, 0);
    SetAcls(descriptor, NULL, FALSE, NULL, FALSE);
    descriptor->lpVtbl->put_SaclDefaulted(descriptor, -1);
    DumpObjectToBinary(descriptor);
}

/* A SACL of audit ACEs (success, failure, object). */
static void CaseToBinarySacl(void)
{
    EXA_SECURITY_DESCRIPTOR *descriptor = NewDescriptor(1, 0);
    EXA_ACCESS_CONTROL_LIST *sacl = NewList(ACL_REVISION_DS_);
    AddEntry(sacl, NewEntry(2, 0x40, 0x10000, 0, NULL, NULL, NameOf(L"S-1-1-0")));
    AddEntry(sacl, NewEntry(2, 0x80, 0x20000, 0, NULL, NULL, NameOf(L"S-1-5-11")));
    AddEntry(sacl, NewEntry(7, 0xC0, 0x100, 1, kMemberAttrGuid, NULL, NameOf(L"S-1-1-0")));
    SetAcls(descriptor, NULL, FALSE, sacl, FALSE);
    DumpObjectToBinary(descriptor);
}

/* A revision other than 1: InitializeSecurityDescriptor refuses it. */
static void CaseToBinaryRevision2(void)
{
    DumpObjectToBinary(NewDescriptor(2, 0));
}

/* Control: the bits 0x3FC0 are taken, the others not. */
static void CaseToBinaryControlBits(void)
{
    EXA_SECURITY_DESCRIPTOR *descriptor = NewDescriptor(1, 0x3FC0 | 0x0017 | 0x8000);
    EXA_ACCESS_CONTROL_LIST *dacl = NewList(ACL_REVISION_);
    AddEntry(dacl, NewEntry(0, 0, 0x1, 0, NULL, NULL, NameOf(L"S-1-1-0")));
    SetAcls(descriptor, dacl, FALSE, NULL, FALSE);
    DumpObjectToBinary(descriptor);
}

/* An empty owner name: no owner. */
static void CaseToBinaryOwnerEmpty(void)
{
    EXA_SECURITY_DESCRIPTOR *descriptor = NewDescriptor(1, 0);
    SetOwnerGroup(descriptor, L"", FALSE, L"", FALSE);
    DumpObjectToBinary(descriptor);
}

/* A "defaulted" owner and group: no SIDs, the defaulted flags. */
static void CaseToBinaryOwnerDefaulted(void)
{
    EXA_SECURITY_DESCRIPTOR *descriptor = NewDescriptor(1, 0);
    SetOwnerGroup(descriptor, NameOf(L"S-1-5-32-544"), TRUE, NameOf(L"S-1-5-18"), TRUE);
    DumpObjectToBinary(descriptor);
}

/* Trustees written as SIDs: looked up as names, then taken as SIDs. */
static void CaseToBinaryStringSid(void)
{
    EXA_SECURITY_DESCRIPTOR *descriptor = NewDescriptor(1, 0);
    EXA_ACCESS_CONTROL_LIST *dacl = NewList(ACL_REVISION_);
    SetOwnerGroup(descriptor, L"S-1-5-32-544", FALSE, L"S-1-5-21-1-2-3-513", FALSE);
    AddEntry(dacl, NewEntry(0, 0, 0x1, 0, NULL, NULL, L"S-1-5-32-545"));
    AddEntry(dacl, NewEntry(0, 0, 0x2, 0, NULL, NULL, L"S-1-5-21-1-2-3-1000"));
    SetAcls(descriptor, dacl, FALSE, NULL, FALSE);
    DumpObjectToBinary(descriptor);
}

/* A name no one knows: the string-SID fallback refuses it too. */
static void CaseToBinaryUnknownName(void)
{
    EXA_SECURITY_DESCRIPTOR *descriptor = NewDescriptor(1, 0);
    EXA_ACCESS_CONTROL_LIST *dacl = NewList(ACL_REVISION_);
    AddEntry(dacl, NewEntry(0, 0, 0x1, 0, NULL, NULL, L"NoSuchAccountExWrapper"));
    SetAcls(descriptor, dacl, FALSE, NULL, FALSE);
    DumpObjectToBinary(descriptor);
}

/* "BUILTIN\Account Operators" (activeds' own names): a group only domain
   controllers have, sent to the machine's domain -- a workstation has none. */
static void CaseToBinaryBuiltinDcGroup(void)
{
    WCHAR trustee[220];
    EXA_SECURITY_DESCRIPTOR *descriptor = NewDescriptor(1, 0);
    EXA_ACCESS_CONTROL_LIST *dacl = NewList(ACL_REVISION_);
    TrusteeName(trustee, g_builtinDomainName, g_accountOperatorsName);
    AddEntry(dacl, NewEntry(0, 0, 0x1, 0, NULL, NULL, trustee));
    SetAcls(descriptor, dacl, FALSE, NULL, FALSE);
    DumpObjectToBinary(descriptor);
}

/* A domain that does not exist: the locator finds no controller. */
static void CaseToBinaryOtherDomain(void)
{
    EXA_SECURITY_DESCRIPTOR *descriptor = NewDescriptor(1, 0);
    SetOwnerGroup(descriptor, L"NOSUCHDOMAINEXW\\Administrator", FALSE, NULL, FALSE);
    DumpObjectToBinary(descriptor);
}

/* ACE types the canonical passes refuse (alarm) and the builder refuses (9). */
static void CaseToBinaryAlarmAce(void)
{
    EXA_SECURITY_DESCRIPTOR *descriptor = NewDescriptor(1, 0);
    EXA_ACCESS_CONTROL_LIST *sacl = NewList(ACL_REVISION_);
    AddEntry(sacl, NewEntry(3, 0, 0x1, 0, NULL, NULL, NameOf(L"S-1-1-0")));
    SetAcls(descriptor, NULL, FALSE, sacl, FALSE);
    DumpObjectToBinary(descriptor);
}

static void CaseToBinaryAceType9(void)
{
    EXA_SECURITY_DESCRIPTOR *descriptor = NewDescriptor(1, 0);
    EXA_ACCESS_CONTROL_LIST *dacl = NewList(ACL_REVISION_);
    AddEntry(dacl, NewEntry(9, 0, 0x1, 0, NULL, NULL, NameOf(L"S-1-1-0")));
    SetAcls(descriptor, dacl, FALSE, NULL, FALSE);
    DumpObjectToBinary(descriptor);
}

/* An object ACE in a revision-2 list: AddAce's own answer. */
static void CaseToBinaryObjectAceRevision2(void)
{
    EXA_SECURITY_DESCRIPTOR *descriptor = NewDescriptor(1, 0);
    EXA_ACCESS_CONTROL_LIST *dacl = NewList(ACL_REVISION_);
    AddEntry(dacl, NewEntry(5, 0, 0x30, 1, kUserClassGuid, NULL, NameOf(L"S-1-1-0")));
    SetAcls(descriptor, dacl, FALSE, NULL, FALSE);
    DumpObjectToBinary(descriptor);
}

/* A list without entries: an empty ACL of the list's revision. */
static void CaseToBinaryEmptyList(void)
{
    EXA_SECURITY_DESCRIPTOR *descriptor = NewDescriptor(1, 0);
    SetAcls(descriptor, NewList(ACL_REVISION_DS_), FALSE, NULL, FALSE);
    DumpObjectToBinary(descriptor);
}

/* Not an object: E_FAIL whatever else. */
static void CaseToBinaryNotDispatch(void)
{
    EXA_VARIANT value;
    void *binary = (void *)1;
    DWORD length = 7;
    HRESULT status;
    VariantInit(&value);
    status = g_objectToBinary(value, &binary, &length, NULL, NULL, NULL, 0);
    DumpText("hr="); DumpHex((DWORD)status);
    DumpText(" binary-untouched="); DumpText(binary == (void *)1 ? "yes" : "no");
    DumpText(" length-untouched="); DumpText(length == 7 ? "yes" : "no");
    value.vt = EXA_VT_DISPATCH;
    value.value.dispatch = NULL;
    status = g_objectToBinary(value, &binary, &length, NULL, NULL, NULL, 0);
    DumpText(" null-dispatch-hr="); DumpHex((DWORD)status);
}

/* A machine account: looked up on this machine through the "other domain"
   path (the computer name names no domain). The SIDs are compared, not
   written: a machine's SIDs are its own. */
static void CaseToBinaryMachineAccount(void)
{
    WCHAR computer[64], trustee[200], domain[64];
    DWORD computerLength = 64, sidLength = 128, domainLength = 64;
    BYTE expected[128];
    EXA_SID_NAME_USE use;
    void *binary = NULL;
    DWORD length = 0;
    PSID owner = NULL;
    BOOL defaulted = FALSE;
    HRESULT status;
    EXA_SECURITY_DESCRIPTOR *descriptor = NewDescriptor(1, 0);

    GetComputerNameW(computer, &computerLength);
    TrusteeName(trustee, computer, L"Administrator");
    if (!LookupAccountNameW(NULL, trustee, expected, &sidLength, domain, &domainLength, &use)) {
        /* the machine's administrator was renamed: nothing to compare */
        DumpText("no-local-administrator");
        descriptor->lpVtbl->Release(descriptor);
        return;
    }
    SetOwnerGroup(descriptor, trustee, FALSE, NULL, FALSE);
    status = ObjectToBinary(descriptor, &binary, &length);
    descriptor->lpVtbl->Release(descriptor);
    DumpText("hr="); DumpHex((DWORD)status);
    if (binary != NULL) {
        GetSecurityDescriptorOwner(binary, &owner, &defaulted);
        DumpText(" owner-is-the-machine-administrator=");
        DumpText(owner != NULL && EqualSid(owner, expected) ? "yes" : "no");
        DumpText(" len-minus-sid="); DumpHex(length - GetLengthSid(expected));
        FreeADsMem(binary);
    }
}

/*--- #29 --------------------------------------------------------------------*/

static void CaseToObjectBasic(void)
{
    EXA_ACL *dacl = NewAcl(0, ACL_REVISION_);
    AppendAce(dacl, 0, 0, 0x120089, L"S-1-1-0");
    AppendAce(dacl, 0, 0x13, 0x1F01FF, L"S-1-5-32-544");
    AppendAce(dacl, 1, 0, 0x10000, L"S-1-5-11");
    AppendAce(dacl, 0, 0, 0x1, L"S-1-3-0");
    AppendAce(dacl, 0, 0x10, 0x2, L"S-1-5-18");
    AppendAce(dacl, 0, 0, 0x3, L"S-1-5-32-545");
    DumpBinaryToObject(MakeDescriptor(L"S-1-5-32-544", L"S-1-5-18", TRUE, dacl, FALSE, NULL, 0));
}

/* SIDs no one can name: an unknown domain's account, a domain itself. */
static void CaseToObjectUnknownSids(void)
{
    EXA_ACL *dacl = NewAcl(0, ACL_REVISION_);
    AppendAce(dacl, 0, 0, 0x1, L"S-1-5-21-1-2-3-1000");
    AppendAce(dacl, 0, 0, 0x2, L"S-1-5-21-1-2-3");
    AppendAce(dacl, 0, 0, 0x4, L"S-1-1-0");
    AppendAce(dacl, 0, 0, 0x8, L"S-1-9-77");
    DumpBinaryToObject(MakeDescriptor(L"S-1-5-21-1-2-3-500", L"S-1-5-21-1-2-3-513", TRUE, dacl,
                                      FALSE, NULL, 0));
}

static void CaseToObjectObjectAces(void)
{
    EXA_ACL *dacl = NewAcl(0, ACL_REVISION_DS_);
    AppendObjectAce(dacl, 5, 0, 0x30, 3, kUserClassGuid, kMemberAttrGuid, L"S-1-5-11");
    AppendObjectAce(dacl, 6, 0x12, 0x10, 1, kMemberAttrGuid, NULL, L"S-1-1-0");
    AppendObjectAce(dacl, 5, 0, 0x8, 2, NULL, kUserClassGuid, L"S-1-5-32-544");
    AppendObjectAce(dacl, 5, 0, 0x4, 0, NULL, NULL, L"S-1-5-18");
    DumpBinaryToObject(MakeDescriptor(NULL, NULL, TRUE, dacl, FALSE, NULL, 0));
}

static void CaseToObjectSacl(void)
{
    EXA_ACL *sacl = NewAcl(1, ACL_REVISION_DS_);
    AppendAce(sacl, 2, 0x40, 0x10000, L"S-1-1-0");
    AppendAce(sacl, 2, 0x80, 0x20000, L"S-1-5-11");
    AppendObjectAce(sacl, 7, 0xC0, 0x100, 1, kMemberAttrGuid, NULL, L"S-1-1-0");
    DumpBinaryToObject(MakeDescriptor(L"S-1-5-32-544", NULL, FALSE, NULL, TRUE, sacl, 0));
}

/* A present NULL DACL, no owner or group, some control bits. */
static void CaseToObjectNullDacl(void)
{
    DumpBinaryToObject(MakeDescriptor(NULL, NULL, TRUE, NULL, FALSE, NULL, 0x1400));
}

static void CaseToObjectEmptyDacl(void)
{
    DumpBinaryToObject(MakeDescriptor(NULL, L"S-1-5-32-545", TRUE, NewAcl(0, ACL_REVISION_), FALSE, NULL, 0));
}

/* A compound ACE (type 4, which needs an ACL of revision 3) has no SID the
   conversion can find: E_FAIL. */
static void CaseToObjectCompound(void)
{
    EXA_ACL *dacl = NewAcl(0, 3);
    BYTE ace[64];
    PSID sid = SidOf(L"S-1-1-0");
    DWORD sidLength = GetLengthSid(sid);
    DWORD size = 12 + 2 * sidLength;
    ace[0] = 4; ace[1] = 0; *(WORD *)(ace + 2) = (WORD)size; *(DWORD *)(ace + 4) = 0x1;
    *(WORD *)(ace + 8) = 1; *(WORD *)(ace + 10) = 0;   /* COMPOUND_ACE_IMPERSONATION */
    ExaCopyBytes(ace + 12, sid, sidLength);
    ExaCopyBytes(ace + 12 + sidLength, sid, sidLength);
    AddAce(dacl, 3, 0xFFFFFFFF, ace, size);
    LocalFree(sid);
    AppendAce(dacl, 0, 0, 0x1, L"S-1-1-0");
    DumpBinaryToObject(MakeDescriptor(NULL, NULL, TRUE, dacl, FALSE, NULL, 0));
}

/* An absolute SD (pointers, not offsets) is read as well. */
static void CaseToObjectAbsolute(void)
{
    static BYTE absolute[EXA_SECURITY_DESCRIPTOR_MIN_LENGTH];
    EXA_ACL *dacl = NewAcl(0, ACL_REVISION_);
    PSID owner = SidOf(L"S-1-5-32-544");
    AppendAce(dacl, 0, 0, 0x1, L"S-1-5-11");
    InitializeSecurityDescriptor(absolute, 1);
    SetSecurityDescriptorOwner(absolute, owner, TRUE);
    SetSecurityDescriptorDacl(absolute, TRUE, dacl, TRUE);
    DumpBinaryToObject(absolute);
    LocalFree(owner);
}

static void CaseToObjectNull(void)
{
    DumpBinaryToObject(NULL);
}

/* #29 then #30: the canonical form of what went in. */
static void CaseRoundTrip(void)
{
    EXA_ACL *dacl = NewAcl(0, ACL_REVISION_DS_);
    EXA_VARIANT value;
    void *binary = NULL;
    DWORD length = 0;
    HRESULT status;
    AppendAce(dacl, 0, 0, 0x1, L"S-1-1-0");
    AppendObjectAce(dacl, 5, 0, 0x30, 3, kUserClassGuid, kMemberAttrGuid, L"S-1-5-11");
    AppendAce(dacl, 1, 0, 0x2, L"S-1-5-32-545");
    AppendAce(dacl, 0, 0x10, 0x4, L"S-1-5-18");
    VariantInit(&value);
    status = g_binaryToObject(MakeDescriptor(L"S-1-5-32-544", L"S-1-5-18", TRUE, dacl, FALSE, NULL, 0x1000),
                              &value, NULL, NULL, NULL, 0);
    DumpText("to-object-hr="); DumpHex((DWORD)status);
    status = g_objectToBinary(value, &binary, &length, NULL, NULL, NULL, 0);
    DumpText(" to-binary-hr="); DumpHex((DWORD)status);
    DumpText(" len="); DumpHex(length);
    DumpText(" sd=");
    if (binary != NULL) { DumpBytes((const BYTE *)binary, length); FreeADsMem(binary); }
    VariantClear(&value);
}

/*---------------------------------------------------------------------------
  Running the cases.
---------------------------------------------------------------------------*/
typedef struct {
    const char *name;
    void (*run)(void);
} TEST_CASE;

static const TEST_CASE kCases[] = {
    { "tobin-basic",               CaseToBinaryBasic },
    { "tobin-canonical",           CaseToBinaryCanonical },
    { "tobin-object-aces",         CaseToBinaryObjectAces },
    { "tobin-dacl-defaulted",      CaseToBinaryDaclDefaulted },
    { "tobin-no-dacl",             CaseToBinaryNoDacl },
    { "tobin-sacl-defaulted",      CaseToBinarySaclDefaulted },
    { "tobin-sacl",                CaseToBinarySacl },
    { "tobin-revision-2",          CaseToBinaryRevision2 },
    { "tobin-control-bits",        CaseToBinaryControlBits },
    { "tobin-owner-empty",         CaseToBinaryOwnerEmpty },
    { "tobin-owner-defaulted",     CaseToBinaryOwnerDefaulted },
    { "tobin-string-sid",          CaseToBinaryStringSid },
    { "tobin-unknown-name",        CaseToBinaryUnknownName },
    { "tobin-builtin-dc-group",    CaseToBinaryBuiltinDcGroup },
    { "tobin-other-domain",        CaseToBinaryOtherDomain },
    { "tobin-alarm-ace",           CaseToBinaryAlarmAce },
    { "tobin-ace-type-9",          CaseToBinaryAceType9 },
    { "tobin-object-ace-rev2",     CaseToBinaryObjectAceRevision2 },
    { "tobin-empty-list",          CaseToBinaryEmptyList },
    { "tobin-not-an-object",       CaseToBinaryNotDispatch },
    { "tobin-machine-account",     CaseToBinaryMachineAccount },
    { "toobj-basic",               CaseToObjectBasic },
    { "toobj-unknown-sids",        CaseToObjectUnknownSids },
    { "toobj-object-aces",         CaseToObjectObjectAces },
    { "toobj-sacl",                CaseToObjectSacl },
    { "toobj-null-dacl",           CaseToObjectNullDacl },
    { "toobj-empty-dacl",          CaseToObjectEmptyDacl },
    { "toobj-compound",            CaseToObjectCompound },
    { "toobj-absolute",            CaseToObjectAbsolute },
    { "toobj-no-descriptor",       CaseToObjectNull },
    { "roundtrip",                 CaseRoundTrip },
};

static BOOL SameText(const char *first, const char *second)
{
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}

static void RunCase(const TEST_CASE *testCase)
{
    DWORD hash, written, index;
    const ADSSD_XP_HASH *expected = NULL;

    g_dumpLength = 0;
    testCase->run();
    hash = DumpHash();
    for (index = 0; index < sizeof(kAdsSdXpHashes) / sizeof(kAdsSdXpHashes[0]); index++)
        if (kAdsSdXpHashes[index].caseName != NULL && SameText(kAdsSdXpHashes[index].caseName, testCase->name))
            expected = &kAdsSdXpHashes[index];
    if (expected == NULL) {
        Emit("ADSSD: CASE ");
    } else if (expected->hash == hash) {
        Emit("ADSSD: PASS ");
        g_passed++;
    } else {
        Emit("ADSSD: FAIL ");
        g_failed++;
    }
    Emit(testCase->name);
    Emit(" hash="); EmitHex(hash);
    if (expected != NULL && expected->hash != hash) { Emit(" xp="); EmitHex(expected->hash); }
    Emit("\r\n");
    if (g_dumpFile != INVALID_HANDLE_VALUE) {
        {
            const char *name = testCase->name;
            DWORD length = 0;
            while (name[length] != 0) length++;
            WriteFile(g_dumpFile, name, length, &written, NULL);
        }
        WriteFile(g_dumpFile, ": ", 2, &written, NULL);
        WriteFile(g_dumpFile, g_dump, g_dumpLength, &written, NULL);
        WriteFile(g_dumpFile, "\r\n", 2, &written, NULL);
    }
}

/* The base name of the module holding `address`. */
static void EmitModuleOf(const void *address)
{
    static WCHAR path[260];
    MEMORY_BASIC_INFORMATION region;
    const WCHAR *name;
    if (address == NULL || VirtualQuery(address, &region, sizeof(region)) != sizeof(region) ||
        GetModuleFileNameW((HMODULE)region.AllocationBase, path, 260) == 0) {
        Emit("(none)");
        return;
    }
    for (name = path; *name != 0; name++) {}
    while (name > path && name[-1] != '\\') name--;
    EmitWide(name);
}

/* The dump file: the first argument of the command line. */
static void OpenDumpFile(void)
{
    WCHAR *cursor = GetCommandLineW();
    if (*cursor == L'"') { cursor++; while (*cursor != 0 && *cursor != L'"') cursor++; if (*cursor) cursor++; }
    else { while (*cursor != 0 && *cursor != L' ') cursor++; }
    while (*cursor == L' ') cursor++;
    if (*cursor != 0)
        g_dumpFile = CreateFileW(cursor, GENERIC_WRITE_, 0, NULL, CREATE_ALWAYS_, 0, NULL);
}

void __stdcall start(void)
{
    HMODULE activeds;
    FARPROC byName29, byName30, byOrdinal29, byOrdinal30;
    DWORD index;

    Emit("ADSSD: START\r\n");
    OpenDumpFile();
    CoInitialize(NULL);
    LoadWellKnownNames();

    activeds = LoadLibraryW(L"activeds.dll");
    byName29 = GetProcAddress(activeds, "BinarySDToSecurityDescriptor");
    byName30 = GetProcAddress(activeds, "SecurityDescriptorToBinarySD");
    byOrdinal29 = GetProcAddress(activeds, (LPCSTR)29);
    byOrdinal30 = GetProcAddress(activeds, (LPCSTR)30);
    if (byName29 != NULL && byName29 == byOrdinal29 && byName30 != NULL && byName30 == byOrdinal30) {
        Emit("ADSSD: PASS exports #29 and #30 by name and ordinal, in ");
        EmitModuleOf((const void *)byName30);
        Emit("\r\n");
        g_passed++;
    } else {
        Emit("ADSSD: FAIL exports #29="); EmitHex((DWORD)byName29); Emit("/"); EmitHex((DWORD)byOrdinal29);
        Emit(" #30="); EmitHex((DWORD)byName30); Emit("/"); EmitHex((DWORD)byOrdinal30); Emit("\r\n");
        g_failed++;
        Emit("ADSSD: RESULT pass="); EmitDecimal((DWORD)g_passed); Emit(" fail="); EmitDecimal((DWORD)g_failed);
        Emit("\r\n");
        ExitProcess((UINT)g_failed);
    }
    g_binaryToObject = (PFN_BinarySDToSecurityDescriptor)byName29;
    g_objectToBinary = (PFN_SecurityDescriptorToBinarySD)byName30;

    /* activeds' own built-in names, as the conversion compares them */
    if (LoadStringW(activeds, 500000, g_builtinDomainName, 100) == 0)
        ConcatWide(g_builtinDomainName, L"BUILTIN");
    if (LoadStringW(activeds, 500002, g_accountOperatorsName, 100) == 0)
        ConcatWide(g_accountOperatorsName, L"Account Operators");

    for (index = 0; index < sizeof(kCases) / sizeof(kCases[0]); index++)
        RunCase(&kCases[index]);

    if (g_dumpFile != INVALID_HANDLE_VALUE)
        CloseHandle(g_dumpFile);
    CoUninitialize();
    Emit("ADSSD: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
