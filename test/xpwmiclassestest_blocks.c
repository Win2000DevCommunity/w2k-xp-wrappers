/*===========================================================================
  xpwmiclassestest_blocks.c -- "/blocks": the classes and objects of the computer,
                               as blocks of memory.

  A class or an object goes to other programs and other computers as a block of memory.
  The host of Windows XP's providers looks through each block that has come from another
  computer before WMI reads it (modules/exwmiprv/exwmiprv_objectblock.c, which this program
  has, too). Blocks made to do harm are the test's on the build host
  (test/host/exwmiprv_objectblock_hosttest.py). Here it is about the others: what WMI itself
  has made must never be refused. So every class of every namespace, objects of the most
  different classes, and events that hold objects are made into blocks as they are for
  another computer, and looked through. On Windows XP the blocks are Windows XP's, which is
  what other computers send.
===========================================================================*/
#include "xpwmiclassestest.h"
#include "../modules/exwmiprv/exwmiprv_objectblock.h"

typedef struct _BLOCK_STREAM BLOCK_STREAM;                              /* IStream, only handed on */

typedef struct _MARSHAL MARSHAL;                                        /* IMarshal, as far as it is needed */
typedef struct {
    EXWMI_UNKNOWN_METHODS(MARSHAL);
    HRESULT (WINAPI *GetUnmarshalClass)(MARSHAL *self, const EXWMI_GUID *interfaceId, PVOID object, DWORD context, PVOID reserved, DWORD flags,
                                        EXWMI_GUID *classId);
    HRESULT (WINAPI *GetMarshalSizeMax)(MARSHAL *self, const EXWMI_GUID *interfaceId, PVOID object, DWORD context, PVOID reserved, DWORD flags,
                                        DWORD *bytes);
    HRESULT (WINAPI *MarshalInterface)(MARSHAL *self, BLOCK_STREAM *stream, const EXWMI_GUID *interfaceId, PVOID object, DWORD context,
                                       PVOID reserved, DWORD flags);
} MARSHAL_METHODS;
struct _MARSHAL { const MARSHAL_METHODS *Methods; };

__declspec(dllimport) HRESULT WINAPI CreateStreamOnHGlobal(HANDLE memory, BOOL isFreedWithIt, BLOCK_STREAM **stream);
__declspec(dllimport) HRESULT WINAPI GetHGlobalFromStream(BLOCK_STREAM *stream, HANDLE *memory);
__declspec(dllimport) PVOID   WINAPI GlobalLock(HANDLE memory);
__declspec(dllimport) BOOL    WINAPI GlobalUnlock(HANDLE memory);

#define FOR_ANOTHER_COMPUTER            2u              /* MSHCTX_DIFFERENTMACHINE */
#define FORWARD_ONLY_AT_ONCE            0x30            /* WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY */
#define ASKED_AT_ONCE                   32u
#define ANSWER_MILLISECONDS             60000
#define NAMED_AT_MOST                   8u              /* of the refused ones of a part */

static const EXWMI_GUID kIidWbemClassObject = EXWMI_IID_WBEM_CLASS_OBJECT;
static const EXWMI_GUID kIidMarshal = { 0x00000003, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

/* What has been looked through for one check. */
typedef struct { DWORD Objects, Refused, Bytes, Largest; } SEEN;

static void Refused(SEEN *seen, WBEM_OBJECT *object, const char *what)
{
    BSTR name = TextOf(object, L"__RELPATH");
    if (name == NULL) name = TextOf(object, L"__CLASS");
    if (seen->Refused++ < NAMED_AT_MOST) InfoText(what, name != NULL ? name : L"(no name)");
    if (name != NULL) SysFreeString(name);
}

static void LookAtBlock(SEEN *seen, WBEM_OBJECT *object, const BYTE *block, DWORD bytes)
{
    if (bytes > seen->Largest) seen->Largest = bytes;
    seen->Bytes += bytes;
    if (!IsObjectBlock(block, bytes)) Refused(seen, object, "refused");
}

/* One object, as it goes to another computer: a signature, the length, the block. */
static void LookThrough(SEEN *seen, WBEM_OBJECT *object)
{
    MARSHAL *marshal = NULL;
    BLOCK_STREAM *stream = NULL;
    HANDLE memory = NULL;
    const DWORD *head;
    seen->Objects++;
    if (EXWMI_FAILED(object->Methods->QueryInterface(object, &kIidMarshal, (PVOID *)&marshal)) ||
        EXWMI_FAILED(CreateStreamOnHGlobal(NULL, TRUE, &stream)) ||
        EXWMI_FAILED(marshal->Methods->MarshalInterface(marshal, stream, &kIidWbemClassObject, object, FOR_ANOTHER_COMPUTER, NULL, 0)) ||
        EXWMI_FAILED(GetHGlobalFromStream(stream, &memory)) || (head = (const DWORD *)GlobalLock(memory)) == NULL) {
        Refused(seen, object, "no block");
    } else {
        if (head[0] == OBJECT_SIGNATURE) LookAtBlock(seen, object, (const BYTE *)(head + 2), head[1]);
        else Refused(seen, object, "another beginning");
        GlobalUnlock(memory);
    }
    Release(marshal);
    Release(stream);
}

static void CheckSeen(const SEEN *seen, LPCWSTR where, BOOL hasToBeSome)
{
    CheckNamed(seen->Refused == 0 && (seen->Objects != 0 || !hasToBeSome), "every one can be read", where, seen->Objects);
}

/*---------------------------------------------------------------------------
  Classes.
---------------------------------------------------------------------------*/
static void LookThroughClasses(WBEM_SERVICES *services, SEEN *seen)
{
    WBEM_ENUMERATOR *enumerator;
    HRESULT result = services->Methods->CreateClassEnum(services, NULL, FORWARD_ONLY_AT_ONCE, NULL, (PVOID *)&enumerator);
    if (EXWMI_FAILED(result)) {
        Same("the classes are asked for", (DWORD)result, 0);
        return;
    }
    GiveIdentity(enumerator);
    while (result == S_OK_) {
        WBEM_OBJECT *classes[ASKED_AT_ONCE];
        ULONG count = 0, index;
        result = enumerator->Methods->Next(enumerator, ANSWER_MILLISECONDS, ASKED_AT_ONCE, classes, &count);
        for (index = 0; index < count; index++) {
            LookThrough(seen, classes[index]);
            Release(classes[index]);
        }
    }
    if (result != WBEM_S_FALSE_) Same("the classes are all there", (DWORD)result, WBEM_S_FALSE_);
    Release(enumerator);
}

/* Objects every namespace has in WMI's database: no provider is asked. */
static const LPCWSTR kKeptEverywhere[] = {
    L"SELECT * FROM __NAMESPACE", L"SELECT * FROM __Provider", L"SELECT * FROM __ProviderRegistration", L"SELECT * FROM __EventFilter",
    L"SELECT * FROM __FilterToConsumerBinding", L"SELECT * FROM __TimerInstruction", L"SELECT * FROM __SystemSecurity"
};

static void LookThroughQuery(WBEM_SERVICES *services, LPCWSTR query, SEEN *seen)
{
    static FOUND found;                         /* too large for the stack */
    DWORD index;
    Find(services, query, &found);
    for (index = 0; index < found.Count; index++) LookThrough(seen, found.Object[index]);
    Forget(&found);
}

/* A namespace with those below it. */
static void CheckNamespace(LPCWSTR path, SEEN *all)
{
    static FOUND found;
    WBEM_SERVICES *services;
    SEEN classes = { 0 }, objects = { 0 };
    WCHAR (*below)[TEXT_CHARACTERS];
    DWORD index, count;
    if (EXWMI_FAILED(Connect(path, &services))) {
        InfoText("a namespace nobody gets into", path);         /* there are such: root\SECURITY */
        return;
    }
    LookThroughClasses(services, &classes);
    CheckSeen(&classes, path, TRUE);
    for (index = 0; index < sizeof(kKeptEverywhere) / sizeof(kKeptEverywhere[0]); index++) LookThroughQuery(services, kKeptEverywhere[index], &objects);
    CheckSeen(&objects, path, FALSE);
    all->Objects += classes.Objects + objects.Objects;
    all->Bytes += classes.Bytes + objects.Bytes;
    if (classes.Largest > all->Largest) all->Largest = classes.Largest;
    if (objects.Largest > all->Largest) all->Largest = objects.Largest;

    /* The names are kept while the next ones are asked for. */
    Find(services, L"SELECT * FROM __NAMESPACE", &found);
    count = found.Count;
    below = (WCHAR (*)[TEXT_CHARACTERS])HeapAlloc(GetProcessHeap(), 0, (count + 1) * sizeof(*below));
    for (index = 0; index < count && below != NULL; index++) {
        BSTR name = TextOf(found.Object[index], L"Name");
        SetText(below[index], path);
        Append(below[index], L"\\");
        Append(below[index], name != NULL ? name : L"");
        if (name != NULL) SysFreeString(name);
    }
    Forget(&found);
    Release(services);
    for (index = 0; index < count && below != NULL; index++) CheckNamespace(below[index], all);
    if (below != NULL) HeapFree(GetProcessHeap(), 0, below);
}

/*---------------------------------------------------------------------------
  Objects.
---------------------------------------------------------------------------*/

/* Of every kind of property: numbers of all sizes, truths, times, references, lists of
   numbers, texts and objects; also objects with some of their properties only. */
static const LPCWSTR kAsked[] = {
    L"SELECT * FROM Win32_OperatingSystem", L"SELECT * FROM Win32_ComputerSystem", L"SELECT * FROM Win32_BIOS", L"SELECT * FROM Win32_Processor",
    L"SELECT * FROM Win32_Process", L"SELECT * FROM Win32_Thread", L"SELECT * FROM Win32_Service", L"SELECT * FROM Win32_SystemDriver",
    L"SELECT * FROM Win32_DiskDrive", L"SELECT * FROM Win32_DiskPartition", L"SELECT * FROM Win32_LogicalDisk",
    L"SELECT * FROM Win32_LogicalDiskToPartition", L"SELECT * FROM Win32_NetworkAdapter", L"SELECT * FROM Win32_NetworkAdapterConfiguration",
    L"SELECT * FROM Win32_PnPEntity", L"SELECT * FROM Win32_SystemUsers", L"SELECT * FROM Win32_Environment", L"SELECT * FROM Win32_TimeZone",
    L"SELECT * FROM Win32_UserAccount WHERE LocalAccount = TRUE", L"SELECT * FROM Win32_Group WHERE LocalAccount = TRUE",
    L"SELECT * FROM Win32_Share", L"SELECT * FROM Win32_DependentService", L"SELECT Name, State FROM Win32_Service",
    L"SELECT Name, IPAddress FROM Win32_NetworkAdapterConfiguration", L"SELECT * FROM Win32_WMISetting", L"SELECT * FROM Win32_LogonSession",
    L"ASSOCIATORS OF {Win32_Service.Name=\"RpcSs\"}", L"REFERENCES OF {Win32_Service.Name=\"RpcSs\"}"
};

static void CheckObjects(void)
{
    DWORD index;
    for (index = 0; index < sizeof(kAsked) / sizeof(kAsked[0]); index++) {
        SEEN seen = { 0 };
        LookThroughQuery(g_cimv2, kAsked[index], &seen);
        CheckSeen(&seen, kAsked[index], index < 6);             /* the others may be empty on some computer */
    }
}

/* Objects in objects: events with what they tell of, a method's parameters, a list of
   objects, classes as values; and objects that have not been anywhere yet. */
static void CheckHeldObjects(void)
{
    SEEN seen = { 0 };
    static FOUND found;
    DWORD index;
    WBEM_OBJECT *descriptor = NewInstance(L"Win32_SecurityDescriptor"), *entry = NewInstance(L"Win32_ACE"), *trustee = NewInstance(L"Win32_Trustee");
    static const BYTE everybody[] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    LookThrough(&seen, trustee);                /* nothing in it */
    PutText(trustee, L"Name", L"\x4E00 \xE9");  /* characters that take two bytes, and of one */
    PutBytes(trustee, L"SID", everybody, sizeof(everybody));
    PutObject(entry, L"Trustee", trustee);
    PutNumber(entry, L"AccessMask", 0xFFFFFFFFu);
    PutListOfOneObject(descriptor, L"DACL", entry);
    PutObject(descriptor, L"Owner", trustee);
    LookThrough(&seen, trustee);
    LookThrough(&seen, entry);
    LookThrough(&seen, descriptor);
    PutText(trustee, L"Name", L"");
    LookThrough(&seen, trustee);
    CheckSeen(&seen, L"Win32_SecurityDescriptor", TRUE);
    Release(descriptor);
    Release(entry);
    Release(trustee);

    memset(&seen, 0, sizeof(seen));
    Find(g_cimv2, L"SELECT * FROM Win32_Service", &found);
    for (index = 0; index < found.Count; index++) {
        WBEM_OBJECT *event = NewInstance(L"__InstanceModificationEvent"), *outer = NewInstance(L"__InstanceModificationEvent");
        PutObject(event, L"TargetInstance", found.Object[index]);
        PutObject(event, L"PreviousInstance", found.Object[found.Count - 1 - index]);
        LookThrough(&seen, event);
        PutObject(outer, L"TargetInstance", event);             /* and once more */
        PutObject(event, L"TargetInstance", found.Object[0]);   /* what was there before is left in the memory */
        LookThrough(&seen, event);
        LookThrough(&seen, outer);
        Release(event);
        Release(outer);
    }
    Forget(&found);
    CheckSeen(&seen, L"__InstanceModificationEvent", TRUE);

    memset(&seen, 0, sizeof(seen));
    Find(g_cimv2, L"SELECT * FROM meta_class WHERE __this ISA \"Win32_Service\" OR __this ISA \"Win32_Process\"", &found);
    for (index = 0; index < found.Count; index++) {
        WBEM_OBJECT *event = NewInstance(L"__ClassModificationEvent");
        PutObject(event, L"TargetClass", found.Object[index]);
        PutObject(event, L"PreviousClass", found.Object[index]);
        LookThrough(&seen, event);
        Release(event);
    }
    Forget(&found);
    CheckSeen(&seen, L"__ClassModificationEvent", TRUE);
}

void CheckBlocks(void)
{
    SEEN all = { 0 };
    g_part = "blocks";
    CheckNamespace(L"root", &all);
    Info("classes and objects kept", all.Objects);
    Info("... their bytes", all.Bytes);
    Info("... the largest", all.Largest);
    CheckObjects();
    CheckHeldObjects();
}
