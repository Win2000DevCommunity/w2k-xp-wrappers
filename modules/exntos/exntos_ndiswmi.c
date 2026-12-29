/*============================================================================
 * exntos_ndiswmi.c -- what a network adapter tells WMI on Windows XP and not
 *                     on Windows 2000: its wireless network (802.11), the
 *                     physical medium it is on, its VLAN.
 *
 * WHY
 * ---
 * The driver of a network adapter answers requests that have numbers (OIDs):
 * for its speed, its address, the name of the wireless network it is in. WMI
 * knows blocks of data by GUIDs. ndis.sys stands between the two: it has a
 * table of GUIDs with the request each stands for, asks every adapter that
 * starts which requests it knows (OID_GEN_SUPPORTED_LIST), and registers the
 * GUIDs of those with WMI for it. A query of the class MSNdis_LinkSpeed then
 * becomes OID_GEN_LINK_SPEED at each adapter.
 *
 * Windows XP's table has 34 requests more: the 32 of wireless adapters, the
 * physical medium and the VLAN. Windows 2000 has wireless adapters as well, and
 * their drivers know these requests -- the programs of their makers use them --,
 * but WMI has none of it: MSNdis_80211_ServiceSetIdentifier (the network's
 * name), MSNdis_80211_BSSIList (the networks in reach) and their relatives
 * answer nothing.
 *
 * WHAT WINDOWS XP DOES (ndis.sys 5.1.2600.5512, read with its symbols)
 * --------------------------------------------------------------------
 * ndisQuerySupportedGuidToOidList makes an adapter's list when WMI asks what it
 * has (IRP_MN_REGINFO): the entries of its table whose request the driver knows,
 * the ones for events, and at the end those the driver brings itself
 * (OID_GEN_SUPPORTED_GUIDS). The list stays with the adapter; every query of WMI
 * looks its GUID up there.
 *
 * ON WINDOWS 2000 (ndis.sys 5.0.2195.6655, read from its own code)
 * ----------------------------------------------------------------
 * The same routine, the same list -- kept at four words of the adapter's
 * structure --, a shorter table. The entries have the same form, and the code
 * that answers a query does not care where an entry came from. So the list is
 * lengthened: ndis.sys registers an adapter with WMI by calling the kernel's
 * IoWMIRegistrationControl; its import leads here (in memory, exntos_imports.c).
 * Before the call goes on, ndis.sys's own routine makes the list, the driver is
 * asked for the requests it knows once more, and the entries of Windows XP's
 * table for them are put in, in front of the driver's own. When WMI then asks, it
 * gets the whole list. Nobody else knows the adapter's list at this time.
 *
 * Where the four words lie and which routines do this is read from ndis.sys's
 * code; an adapter is one only when its structure points back at its device. A
 * library that looks otherwise is left alone.
 *
 * The classes with these GUIDs are in modules/exwmiprv/xpdrivers.mof. Who may set
 * something through WMI -- a WEP key, for one -- is a matter of the GUIDs'
 * security, which Setup enters (exwrapsetup.c, "kAdministratorsBlocks"): Windows
 * XP's ndis.sys asks for the privilege to load drivers there.
 *============================================================================*/
#include "exntos.h"

__declspec(dllimport) NTSTATUS __stdcall IoWMIRegistrationControl(PVOID deviceObject, ULONG action);

#define WMIREG_ACTION_REGISTER          1

/* NDIS_GUID: an entry of the library's table and of an adapter's list. */
typedef struct _ADAPTER_BLOCK {
    EXN_GUID Guid;
    ULONG    Request;                   /* the OID                                     */
    ULONG    DataBytes;                 /* or DATA_BYTES_VARY                          */
    ULONG    Flags;
} ADAPTER_BLOCK;
#define DATA_BYTES_VARY                 0xFFFFFFFFUL
#define BLOCK_IS_A_REQUEST              0x00000001UL    /* fNDIS_GUID_TO_OID           */
#define BLOCK_CANNOT_BE_SET             0x40000000UL    /* ndis.sys's own, on both systems */

#define SETTABLE                        BLOCK_IS_A_REQUEST
#define READ_ONLY                       (BLOCK_IS_A_REQUEST | BLOCK_CANNOT_BE_SET)

/* What Windows XP's table has more, with the class of each in root\wmi. */
static const ADAPTER_BLOCK kXpBlocks[] = {
    { { 0x765DC702, 0xC5E8, 0x4B67, { 0x84, 0x3B, 0x3F, 0x5A, 0x4F, 0xF2, 0x64, 0x8B } }, 0x0001021C, 4,  SETTABLE },   /* MSNdis_VlanIdentifier */
    { { 0x418CA16D, 0x3937, 0x4208, { 0x94, 0x0A, 0xEC, 0x61, 0x96, 0x27, 0x80, 0x85 } }, 0x00010202, 4,  READ_ONLY },  /* MSNdis_PhysicalMediumType */
    /* MSNdis_80211_ ... */
    { { 0x2504B6C2, 0x1FA5, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D010101, 6,  READ_ONLY },  /* BaseServiceSetIdentifier */
    { { 0x7D2A90EA, 0x2041, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D010102, 36, READ_ONLY },  /* ServiceSetIdentifier */
    { { 0x8531D6E6, 0x2041, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D010203, DATA_BYTES_VARY, READ_ONLY }, /* NetworkTypesSupported */
    { { 0x857E2326, 0x2041, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D010204, 4,  READ_ONLY },  /* NetworkTypeInUse */
    { { 0x85BE837C, 0x2041, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D010216, 4,  READ_ONLY },  /* PowerMode */
    { { 0x11E6BA76, 0x2053, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D010205, 4,  READ_ONLY },  /* TransmitPowerLevel */
    { { 0x1507DB16, 0x2053, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D010206, 4,  READ_ONLY },  /* ReceivedSignalStrength */
    { { 0x155689B8, 0x2053, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D010207, 4,  READ_ONLY },  /* ReceivedSignalStrengthEventTrigger */
    { { 0x69526F9A, 0x2062, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D010217, DATA_BYTES_VARY, READ_ONLY }, /* BSSIList */
    { { 0x697D5A7E, 0x2062, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D010108, 4,  READ_ONLY },  /* InfrastructureMode */
    { { 0x69AAA7C4, 0x2062, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D010209, 4,  READ_ONLY },  /* FragmentationThreshold */
    { { 0x0134D07E, 0x2064, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D01020A, 4,  READ_ONLY },  /* RTSThreshold */
    { { 0x01779336, 0x2064, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D01020B, 4,  READ_ONLY },  /* NumberOfAntennas */
    { { 0x01AC07A2, 0x2064, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D01020C, 4,  READ_ONLY },  /* ReceiveAntennaSelected */
    { { 0x01DBB74A, 0x2064, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D01020D, 4,  READ_ONLY },  /* TransmitAntennaSelected */
    { { 0x49DB8722, 0x2068, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D01020E, DATA_BYTES_VARY, READ_ONLY }, /* DataRates */
    { { 0x452EE08E, 0x2536, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D010210, DATA_BYTES_VARY, READ_ONLY }, /* DesiredDataRates */
    { { 0x4A4DF982, 0x2068, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D010211, 32, READ_ONLY },  /* Configuration */
    { { 0x42BB73B0, 0x2129, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D020212, 200, READ_ONLY }, /* Statistics */
    { { 0x4307BFF0, 0x2129, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D010113, 16, SETTABLE },   /* AddWEP */
    { { 0x433C345C, 0x2129, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D010114, 4,  SETTABLE },   /* RemoveWEP */
    { { 0x43671F40, 0x2129, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D010115, 4,  SETTABLE },   /* Disassociate */
    { { 0x0D9E01E1, 0xBA70, 0x11D4, { 0xB6, 0x75, 0x00, 0x20, 0x48, 0x57, 0x03, 0x37 } }, 0x0D01011A, 4,  SETTABLE },   /* BssIdListScan */
    { { 0x43920A24, 0x2129, 0x11D4, { 0x97, 0xEB, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D010118, 4,  READ_ONLY },  /* AuthenticationMode */
    { { 0x6733C4E9, 0x4792, 0x11D4, { 0x97, 0xF1, 0x00, 0xC0, 0x4F, 0x79, 0xC4, 0x03 } }, 0x0D010119, 4,  READ_ONLY },  /* PrivacyFilter */
    { { 0xB027A21F, 0x3CFA, 0x4125, { 0x80, 0x0B, 0x3F, 0x7A, 0x18, 0xFD, 0xDC, 0xDC } }, 0x0D01011B, 4,  READ_ONLY },  /* WEPStatus */
    { { 0x748B14E8, 0x32EE, 0x4425, { 0xB9, 0x1B, 0xC9, 0x84, 0x8C, 0x58, 0xB5, 0x5A } }, 0x0D01011C, 4,  SETTABLE },   /* ReloadDefaults */
    /* The keys of WPA, without a class on Windows XP: OID_802_11_ADD_KEY, _REMOVE_KEY,
       _ASSOCIATION_INFORMATION, _TEST and _MEDIA_STREAM_MODE. */
    { { 0xAB8B5A62, 0x1D51, 0x49D8, { 0xBA, 0x5C, 0xFA, 0x98, 0x0B, 0xE0, 0x3A, 0x1D } }, 0x0D01011D, DATA_BYTES_VARY, SETTABLE },
    { { 0x73CB28E9, 0x3188, 0x42D5, { 0xB5, 0x53, 0xB2, 0x12, 0x37, 0xE6, 0x08, 0x8C } }, 0x0D01011E, 16, SETTABLE },
    { { 0xA08D4DD0, 0x960E, 0x40BD, { 0x8C, 0xF6, 0xC5, 0x38, 0xAF, 0x98, 0xF2, 0xE3 } }, 0x0D01011F, DATA_BYTES_VARY, SETTABLE },
    { { 0x4B9CA16A, 0x6A60, 0x4E9D, { 0x92, 0x0C, 0x63, 0x35, 0x95, 0x3F, 0xA0, 0xB5 } }, 0x0D010120, DATA_BYTES_VARY, SETTABLE },
    { { 0x0A56AF66, 0xD84B, 0x49EB, { 0xA2, 0x8D, 0x52, 0x82, 0xCB, 0xB6, 0xD0, 0xCD } }, 0x0D010121, DATA_BYTES_VARY, SETTABLE },
};
#define XP_BLOCK_COUNT                  (sizeof(kXpBlocks) / sizeof(kXpBlocks[0]))

/* NDIS_REQUEST, as ndis.sys fills it in for a request of its own. */
typedef struct _ADAPTER_REQUEST {
    ULONG Reserved[3];
    ULONG Flags;
    ULONG Type;                         /* 0: a query                                  */
    ULONG Oid;
    PVOID Buffer;
    ULONG BufferLength;
    ULONG BytesWritten;
    ULONG BytesNeeded;
    ULONG ForTheLibrary[13];
} ADAPTER_REQUEST;
#define REQUEST_FLAGS_OF_THE_LIBRARY    4
#define OID_GEN_SUPPORTED_LIST          0x00010101UL
#define STATUS_INVALID_LENGTH_OF_NDIS   ((NTSTATUS)0xC0010014L)
#define STATUS_BUFFER_TOO_SHORT_OF_NDIS ((NTSTATUS)0xC0010016L)
#define OIDS_BYTES_AT_MOST              0x4000UL

#define DEVICE_OBJECT_EXTENSION         0x28
#define ADAPTER_IN_DEVICE_EXTENSION     0x48        /* NDIS_MINIPORT_BLOCK, behind the library's own part */
#define ADAPTER_NULL_VALUE              0x00        /* 0, how Windows 2000 tells it from an NDIS 3 driver's */
#define ADAPTER_DEVICE_OBJECT           0x108
#define POOL_TAG_ADAPTER_LIST           0x3177444EUL    /* 'NDw1', ndis.sys's own: it frees the list */
#define POOL_TAG_OIDS                   0x69577845UL    /* 'ExWi' */

typedef NTSTATUS (__stdcall *MAKE_ADAPTER_LIST)(UCHAR *adapter);
typedef NTSTATUS (__stdcall *REQUEST_OF_ADAPTER)(UCHAR *adapter, PVOID open, ULONG isSet, ADAPTER_REQUEST *request, PVOID timeout);

/* What ndis.sys's code says; the four words are offsets in the adapter's structure. */
static struct {
    MAKE_ADAPTER_LIST  MakeList;        /* ndisQuerySupportedGuidToOidList             */
    REQUEST_OF_ADAPTER AskDriver;       /* ndisQuerySetMiniport                        */
    ULONG List, Count;                  /* the list, and how many entries (USHORT) ... */
    ULONG OwnBlocks, OwnCount;          /* ... of which the last are the driver's own  */
} g_library;

/*----------------------------------------------------------------------------
 * An adapter's list.
 *--------------------------------------------------------------------------*/
/* The requests the driver knows, the caller's to free, or NULL. */
static ULONG *RequestsOf(UCHAR *adapter, ULONG *count)
{
    ADAPTER_REQUEST request;
    ULONG *oids;
    NTSTATUS status;
    memset(&request, 0, sizeof(request));
    request.Flags = REQUEST_FLAGS_OF_THE_LIBRARY;
    request.Oid = OID_GEN_SUPPORTED_LIST;
    status = g_library.AskDriver(adapter, NULL, FALSE, &request, NULL);
    if ((status != STATUS_INVALID_LENGTH_OF_NDIS && status != STATUS_BUFFER_TOO_SHORT_OF_NDIS) || request.BytesNeeded == 0 ||
        request.BytesNeeded > OIDS_BYTES_AT_MOST) return NULL;
    oids = ExAllocatePoolWithTag(NONPAGED_POOL, request.BytesNeeded, POOL_TAG_OIDS);
    if (oids == NULL) return NULL;
    request.Buffer = oids;
    request.BufferLength = request.BytesNeeded;
    request.BytesWritten = request.BytesNeeded = 0;
    status = g_library.AskDriver(adapter, NULL, FALSE, &request, NULL);
    if (!NT_SUCCESS(status)) {
        ExFreePool(oids);
        return NULL;
    }
    *count = (request.BytesWritten < request.BufferLength ? request.BytesWritten : request.BufferLength) / sizeof(ULONG);
    return oids;
}

static BOOLEAN KnowsRequest(const ULONG *oids, ULONG count, ULONG oid)
{
    ULONG index;
    for (index = 0; index < count; index++) if (oids[index] == oid) return TRUE;
    return FALSE;
}

static BOOLEAN IsInList(const ADAPTER_BLOCK *list, ULONG count, const EXN_GUID *guid)
{
    ULONG index;
    for (index = 0; index < count; index++) if (ExnIsSameGuid(&list[index].Guid, guid)) return TRUE;
    return FALSE;
}

/* Windows XP's entries for the requests in `oids` into the adapter's list. */
static void LengthenList(UCHAR *adapter, const ULONG *oids, ULONG oidCount)
{
    ADAPTER_BLOCK **listOf = (ADAPTER_BLOCK **)(adapter + g_library.List), *list = *listOf, *longer;
    USHORT *countOf = (USHORT *)(adapter + g_library.Count);
    ULONG count = *countOf, ownCount = *(USHORT *)(adapter + g_library.OwnCount), index, added = 0, at;
    if (list == NULL || ownCount > count) return;
    for (index = 0; index < XP_BLOCK_COUNT; index++)
        if (KnowsRequest(oids, oidCount, kXpBlocks[index].Request) && !IsInList(list, count, &kXpBlocks[index].Guid)) added++;
    if (added == 0) return;
    longer = ExAllocatePoolWithTag(NONPAGED_POOL, (count + added) * sizeof(*longer), POOL_TAG_ADAPTER_LIST);
    if (longer == NULL) return;
    at = count - ownCount;
    memcpy(longer, list, at * sizeof(*list));
    for (index = 0; index < XP_BLOCK_COUNT; index++)
        if (KnowsRequest(oids, oidCount, kXpBlocks[index].Request) && !IsInList(list, count, &kXpBlocks[index].Guid))
            longer[at++] = kXpBlocks[index];
    memcpy(longer + at, list + count - ownCount, ownCount * sizeof(*list));
    if (ownCount != 0) *(ADAPTER_BLOCK **)(adapter + g_library.OwnBlocks) = longer + at;
    *listOf = longer;
    *countOf = (USHORT)(count + added);
    ExFreePool(list);
}

/* The adapter of a device ndis.sys registers, or NULL when it is none. */
static UCHAR *AdapterOf(PVOID deviceObject)
{
    UCHAR *extension = *(UCHAR **)((UCHAR *)deviceObject + DEVICE_OBJECT_EXTENSION);
    UCHAR *adapter = extension + ADAPTER_IN_DEVICE_EXTENSION;
    if (extension == NULL || !MmIsAddressValid(adapter) || !MmIsAddressValid(adapter + ADAPTER_DEVICE_OBJECT) ||
        !MmIsAddressValid(adapter + g_library.OwnCount)) return NULL;
    if (*(PVOID *)(adapter + ADAPTER_NULL_VALUE) != NULL || *(PVOID *)(adapter + ADAPTER_DEVICE_OBJECT) != deviceObject) return NULL;
    return adapter;
}

/* ndis.sys's IoWMIRegistrationControl. */
static NTSTATUS __stdcall RegisterAdapter(PVOID deviceObject, ULONG action)
{
    if (action == WMIREG_ACTION_REGISTER && KeGetCurrentIrql() == PASSIVE_IRQL) {
        UCHAR *adapter = AdapterOf(deviceObject);
        if (adapter != NULL && *(PVOID *)(adapter + g_library.List) == NULL && g_library.MakeList(adapter) == STATUS_SUCCESS) {
            ULONG count, *oids = RequestsOf(adapter, &count);
            if (oids != NULL) {
                LengthenList(adapter, oids, count);
                ExFreePool(oids);
            }
        }
    }
    return IoWMIRegistrationControl(deviceObject, action);
}

/*----------------------------------------------------------------------------
 * The library.
 *--------------------------------------------------------------------------*/
#define ROUTINE_BYTES_AT_MOST           0x400

void ExnBindNetworkWmi(const EXN_CODE_IMAGE *library)
{
    /* The end of ndisQuerySupportedGuidToOidList (ebx: the adapter): the list and its
       count are kept, and without entries of the driver's own those two are cleared. */
    static const USHORT kKeepList[] = {
        0x89, 0x8B, EXN_ANY_BYTE, EXN_ANY_BYTE, 0x00, 0x00,                 /* mov [ebx+List], ecx     */
        0x66, 0x89, 0x93, EXN_ANY_BYTE, EXN_ANY_BYTE, 0x00, 0x00,           /* mov [ebx+Count], dx     */
        0x0F, 0x85, EXN_ANY_BYTE, EXN_ANY_BYTE, EXN_ANY_BYTE, EXN_ANY_BYTE, /* jne                     */
        0x83, 0xA3, EXN_ANY_BYTE, EXN_ANY_BYTE, 0x00, 0x00, 0x00,           /* and [ebx+OwnBlocks], 0  */
        0x66, 0x83, 0xA3, EXN_ANY_BYTE, EXN_ANY_BYTE, 0x00, 0x00, 0x00      /* and word [ebx+OwnCount], 0 */
    };
    /* ... and its beginning. */
    static const USHORT kEntry[] = {
        0x55, 0x8B, 0xEC, 0x83, 0xEC, EXN_ANY_BYTE,                         /* push ebp; mov ebp, esp; sub esp, n */
        0x53, 0x56, 0x57, 0x6A, 0x17,                                       /* push ebx; esi; edi; 17h (dwords of a request) */
        0x8B, 0x5D, 0x08                                                    /* mov ebx, [ebp+8]        */
    };
    /* The question for the requests, and the call that asks it. */
    static const USHORT kAskForList[] = {
        0xC7, 0x45, EXN_ANY_BYTE, 0x01, 0x01, 0x01, 0x00,                   /* mov [request.Oid], OID_GEN_SUPPORTED_LIST */
        0x89, 0x75, EXN_ANY_BYTE, 0x89, 0x75, EXN_ANY_BYTE, 0x89, 0x75, EXN_ANY_BYTE,
        0xE8                                                                /* call ndisQuerySetMiniport */
    };
    static EXN_IMPORT_BINDING binding;
    const UCHAR *keepList = ExnFindOnlyInImage(library, EXN_SEQUENCE(kKeepList)), *entry, *askDriver;
    LONG at;

    if (g_library.MakeList != NULL || keepList == NULL) return;
    entry = NULL;
    for (at = 0; at < ROUTINE_BYTES_AT_MOST && keepList - at > library->Base; at++)
        if (ExnFindSequence(library, keepList - at, sizeof(kEntry) / sizeof(kEntry[0]), EXN_SEQUENCE(kEntry)) == 0) {
            entry = keepList - at;
            break;
        }
    if (entry == NULL) return;
    at = ExnFindSequence(library, entry, ROUTINE_BYTES_AT_MOST, EXN_SEQUENCE(kAskForList));
    if (at == EXN_SEQUENCE_NOT_FOUND) return;
    askDriver = ExnCallTarget(library, entry + at + sizeof(kAskForList) / sizeof(kAskForList[0]) - 1);
    if (askDriver == NULL) return;

    g_library.List = *(const ULONG *)(keepList + 2);
    g_library.Count = *(const ULONG *)(keepList + 9);
    g_library.OwnBlocks = *(const ULONG *)(keepList + 21);
    g_library.OwnCount = *(const ULONG *)(keepList + 29);
    g_library.AskDriver = (REQUEST_OF_ADAPTER)(ULONG_PTR)askDriver;
    g_library.MakeList = (MAKE_ADAPTER_LIST)(ULONG_PTR)entry;
    binding.WindowsRoutine = (PVOID)IoWMIRegistrationControl;
    binding.XpRoutine = (PVOID)RegisterAdapter;
    if (ExnReplaceImports((PVOID)library->Base, library->Size, &binding, 1) != 0) ExnKeepLoadedUntilRestart();
}
