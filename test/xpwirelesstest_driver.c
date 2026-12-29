/*===========================================================================
  xpwirelesstest_driver.c -- XPWLANT.SYS: a wireless network adapter without a
                             radio, for the test of what Windows XP's WMI says
                             about one.

  An NDIS 5.0 miniport driver, as they were written for Windows 2000 and Windows
  XP: it knows the requests of an Ethernet adapter and those of 802.11
  (OID_802_11_xxx), and answers them out of a table (g_answers) with the values of
  xpwirelesstest.h. What is set is kept and answered from then on. It sends every
  packet into nothing and receives none. The test (xpwmiclassestest_network.c)
  makes the device and removes it again.
===========================================================================*/
#include "exntos.h"
#include "xpwirelesstest.h"

typedef LONG NDIS_RESULT;
#define NDIS_SUCCESS                    ((NDIS_RESULT)0x00000000L)
#define NDIS_FAILURE                    ((NDIS_RESULT)0xC0000001L)
#define NDIS_NOT_SUPPORTED              ((NDIS_RESULT)0xC00000BBL)
#define NDIS_INVALID_LENGTH             ((NDIS_RESULT)0xC0010014L)
#define NDIS_INVALID_DATA               ((NDIS_RESULT)0xC0010015L)
#define NDIS_BUFFER_TOO_SHORT           ((NDIS_RESULT)0xC0010016L)
#define NDIS_INVALID_OID                ((NDIS_RESULT)0xC0010017L)
#define NDIS_UNSUPPORTED_MEDIA          ((NDIS_RESULT)0xC0010019L)
#define NDIS_MEDIUM_802_3               0
#define NDIS_INTERFACE_INTERNAL         0

/* NDIS_MINIPORT_CHARACTERISTICS of NDIS 5.0. */
typedef struct _MINIPORT_ROUTINES {
    UCHAR MajorVersion, MinorVersion;
    USHORT Filler;
    ULONG Reserved;
    PVOID CheckForHang, DisableInterrupt, EnableInterrupt, Halt, HandleInterrupt, Initialize, Isr, QueryInformation,
          Reconfigure, Reset, Send, SetInformation, TransferData;
    PVOID ReturnPacket, SendPackets, AllocateComplete;
    PVOID CoCreateVc, CoDeleteVc, CoActivateVc, CoDeactivateVc, CoSendPackets, CoRequest;
} MINIPORT_ROUTINES;

__declspec(dllimport) void        __stdcall NdisInitializeWrapper(PVOID *wrapper, PVOID driverObject, PVOID registryPath, PVOID reserved);
__declspec(dllimport) NDIS_RESULT __stdcall NdisMRegisterMiniport(PVOID wrapper, MINIPORT_ROUTINES *routines, ULONG length);
__declspec(dllimport) void        __stdcall NdisTerminateWrapper(PVOID wrapper, PVOID reserved);
__declspec(dllimport) void        __stdcall NdisMSetAttributesEx(PVOID adapter, PVOID context, ULONG checkSeconds, ULONG flags,
                                                                 ULONG interfaceType);

/*---------------------------------------------------------------------------
  The answers.
---------------------------------------------------------------------------*/
#define DATA_BYTES_AT_MOST              512u
typedef struct _ANSWER {
    ULONG   Oid;
    BOOLEAN MayBeRead, MayBeSet;
    ULONG   Length;                     /* the answer's now                                          */
    ULONG   LongestLength;              /* of what may be set (0: Length)                            */
    UCHAR   Data[DATA_BYTES_AT_MOST];
} ANSWER;
#define NUMBER(value)   (UCHAR)((ULONG)(value)), (UCHAR)((ULONG)(value) >> 8), (UCHAR)((ULONG)(value) >> 16), (UCHAR)((ULONG)(value) >> 24)
#define READ_NUMBER(oid, value)     { oid, TRUE, FALSE, 4, 0, { NUMBER(value) } }
#define SET_NUMBER(oid, value)      { oid, TRUE, TRUE, 4, 0, { NUMBER(value) } }
#define ONLY_SET(oid, longest)      { oid, FALSE, TRUE, 0, longest, { 0 } }

static ANSWER g_answers[] = {
    /* an Ethernet adapter's */
    READ_NUMBER(0x00010102, 0),                 /* OID_GEN_HARDWARE_STATUS: ready    */
    READ_NUMBER(0x00010103, NDIS_MEDIUM_802_3), /* _MEDIA_SUPPORTED                  */
    READ_NUMBER(0x00010104, NDIS_MEDIUM_802_3), /* _MEDIA_IN_USE                     */
    READ_NUMBER(0x00010105, 1500),              /* _MAXIMUM_LOOKAHEAD                */
    READ_NUMBER(0x00010106, 1500),              /* _MAXIMUM_FRAME_SIZE               */
    READ_NUMBER(0x00010107, 540000),            /* _LINK_SPEED: 54 Mbit/s            */
    READ_NUMBER(0x00010108, 65536),             /* _TRANSMIT_BUFFER_SPACE            */
    READ_NUMBER(0x00010109, 65536),             /* _RECEIVE_BUFFER_SPACE             */
    READ_NUMBER(0x0001010A, 1514),              /* _TRANSMIT_BLOCK_SIZE              */
    READ_NUMBER(0x0001010B, 1514),              /* _RECEIVE_BLOCK_SIZE               */
    READ_NUMBER(0x0001010C, 0x00584502),        /* _VENDOR_ID                        */
    { 0x0001010D, TRUE, FALSE, 15, 0, "ExWrapper test" },       /* _VENDOR_DESCRIPTION */
    SET_NUMBER(0x0001010E, 0),                  /* _CURRENT_PACKET_FILTER            */
    SET_NUMBER(0x0001010F, 1500),               /* _CURRENT_LOOKAHEAD                */
    { 0x00010110, TRUE, FALSE, 2, 0, { 0x00, 0x05 } },          /* _DRIVER_VERSION: 5.0 */
    READ_NUMBER(0x00010111, 1514),              /* _MAXIMUM_TOTAL_SIZE               */
    ONLY_SET(0x00010112, 4),                    /* _PROTOCOL_OPTIONS                 */
    READ_NUMBER(0x00010113, 0x0A),              /* _MAC_OPTIONS: serialized receives, no loopback */
    READ_NUMBER(0x00010114, 0),                 /* _MEDIA_CONNECT_STATUS: connected  */
    READ_NUMBER(0x00010115, 1),                 /* _MAXIMUM_SEND_PACKETS             */
    READ_NUMBER(0x00010116, 1),                 /* _VENDOR_DRIVER_VERSION            */
    READ_NUMBER(0x00020101, 0), READ_NUMBER(0x00020102, 0), READ_NUMBER(0x00020103, 0),         /* packets sent, received, not sent */
    READ_NUMBER(0x00020104, 0), READ_NUMBER(0x00020105, 0),     /* received with an error, lost      */
    { 0x01010101, TRUE, FALSE, 6, 0, { 0x02, 0x45, 0x58, 0x57, 0x54, 0x31 } },  /* OID_802_3_PERMANENT_ADDRESS */
    { 0x01010102, TRUE, FALSE, 6, 0, { 0x02, 0x45, 0x58, 0x57, 0x54, 0x31 } },  /* _CURRENT_ADDRESS  */
    { 0x01010103, TRUE, TRUE, 0, 192, { 0 } },  /* _MULTICAST_LIST                   */
    READ_NUMBER(0x01010104, 32),                /* _MAXIMUM_LIST_SIZE                */
    READ_NUMBER(0x01020101, 0), READ_NUMBER(0x01020102, 0), READ_NUMBER(0x01020103, 0),         /* alignment errors, collisions */
    /* Windows XP's */
    READ_NUMBER(0x00010202, WLAN_PHYSICAL_MEDIUM),
    SET_NUMBER(0x0001021C, WLAN_VLAN),
    /* the wireless network: OID_802_11_xxx */
    { 0x0D010101, TRUE, TRUE, 6, 0, WLAN_ACCESS_POINT },        /* BSSID             */
    { 0x0D010102, TRUE, TRUE, 36, 0, { 0 } },   /* SSID (FillAnswers)                */
    { 0x0D010203, TRUE, FALSE, 12, 0, { NUMBER(2), NUMBER(0), NUMBER(1) } },    /* NETWORK_TYPES_SUPPORTED */
    SET_NUMBER(0x0D010204, WLAN_NETWORK_TYPE),
    SET_NUMBER(0x0D010205, WLAN_POWER),
    READ_NUMBER(0x0D010206, WLAN_SIGNAL),
    SET_NUMBER(0x0D010207, WLAN_TRIGGER),
    SET_NUMBER(0x0D010108, WLAN_INFRASTRUCTURE),
    SET_NUMBER(0x0D010209, WLAN_FRAGMENTATION),
    SET_NUMBER(0x0D01020A, WLAN_RTS),
    READ_NUMBER(0x0D01020B, WLAN_ANTENNAS),
    SET_NUMBER(0x0D01020C, WLAN_RECEIVE_ANTENNA),
    SET_NUMBER(0x0D01020D, WLAN_TRANSMIT_ANTENNA),
    { 0x0D01020E, TRUE, FALSE, 8, 0, WLAN_RATES },              /* SUPPORTED_RATES   */
    { 0x0D010210, TRUE, TRUE, 8, 0, WLAN_RATES },               /* DESIRED_RATES     */
    { 0x0D010211, TRUE, TRUE, 32, 0, { NUMBER(32), NUMBER(WLAN_BEACON_PERIOD), NUMBER(WLAN_ATIM_WINDOW), NUMBER(WLAN_CHANNEL_KHZ),
                                       NUMBER(16), NUMBER(0), NUMBER(0), NUMBER(0) } },         /* CONFIGURATION */
    { 0x0D020212, TRUE, FALSE, 104, 0, { 0 } }, /* STATISTICS (FillAnswers)          */
    ONLY_SET(0x0D010113, 128),                  /* ADD_WEP                           */
    ONLY_SET(0x0D010114, 4),                    /* REMOVE_WEP                        */
    ONLY_SET(0x0D010115, 4),                    /* DISASSOCIATE                      */
    SET_NUMBER(0x0D010216, WLAN_POWER_MODE),
    { 0x0D010217, TRUE, FALSE, 0, 0, { 0 } },   /* BSSID_LIST (FillAnswers)          */
    SET_NUMBER(0x0D010118, WLAN_AUTHENTICATION),
    SET_NUMBER(0x0D010119, WLAN_PRIVACY_FILTER),
    ONLY_SET(0x0D01011A, 4),                    /* BSSID_LIST_SCAN                   */
    SET_NUMBER(0x0D01011B, WLAN_WEP_STATUS),
    ONLY_SET(0x0D01011C, 4),                    /* RELOAD_DEFAULTS                   */
};
#define ANSWER_COUNT                    (sizeof(g_answers) / sizeof(g_answers[0]))
#define OID_GEN_SUPPORTED_LIST          0x00010101UL
#define OID_802_11_SSID                 0x0D010102UL
#define OID_802_11_STATISTICS           0x0D020212UL
#define OID_802_11_BSSID_LIST           0x0D010217UL

static ANSWER *AnswerTo(ULONG oid)
{
    ULONG index;
    for (index = 0; index < ANSWER_COUNT; index++) if (g_answers[index].Oid == oid) return &g_answers[index];
    return NULL;
}

static UCHAR *PutNumber(UCHAR *at, ULONG number) { *(ULONG *)at = number; return at + sizeof(ULONG); }
static UCHAR *PutBytes(UCHAR *at, const void *bytes, ULONG length) { memcpy(at, bytes, length); return at + length; }

/* The answers that are more than a number. */
static void FillAnswers(void)
{
    static const UCHAR accessPoint[6] = WLAN_ACCESS_POINT, rates[8] = WLAN_RATES;
    ANSWER *name = AnswerTo(OID_802_11_SSID), *statistics = AnswerTo(OID_802_11_STATISTICS), *networks = AnswerTo(OID_802_11_BSSID_LIST);
    UCHAR *at;
    ULONG index;

    at = PutNumber(name->Data, WLAN_NETWORK_NAME_BYTES);                /* NDIS_802_11_SSID */
    PutBytes(at, WLAN_NETWORK_NAME, WLAN_NETWORK_NAME_BYTES);

    at = PutNumber(PutNumber(statistics->Data, statistics->Length), 0); /* NDIS_802_11_STATISTICS: the length, then numbers of 64 bits */
    for (index = 0; index < WLAN_COUNTERS; index++) at = PutNumber(PutNumber(at, WLAN_FIRST_COUNTER + index), 0);

    at = PutNumber(networks->Data, WLAN_NETWORKS);                      /* NDIS_802_11_BSSID_LIST: NDIS_WLAN_BSSID's */
    for (index = 0; index < WLAN_NETWORKS; index++) {
        UCHAR address[8] = { 0 }, thisName[32] = { 0 };
        memcpy(address, accessPoint, sizeof(accessPoint));
        address[5] = (UCHAR)(address[5] + index);
        memcpy(thisName, WLAN_NETWORK_NAME, WLAN_NETWORK_NAME_BYTES);
        thisName[WLAN_NETWORK_NAME_BYTES] = (UCHAR)('1' + index);
        at = PutNumber(at, 104);                                        /* its length            */
        at = PutBytes(at, address, sizeof(address));                    /* with the two reserved */
        at = PutNumber(at, WLAN_NETWORK_NAME_BYTES + 1);
        at = PutBytes(at, thisName, sizeof(thisName));
        at = PutNumber(at, index & 1);                                  /* privacy               */
        at = PutNumber(at, (ULONG)(WLAN_SIGNAL - 3 * (LONG)index));
        at = PutNumber(at, WLAN_NETWORK_TYPE);
        at = PutNumber(PutNumber(PutNumber(PutNumber(at, 32), WLAN_BEACON_PERIOD), WLAN_ATIM_WINDOW), WLAN_CHANNEL_KHZ + 5000 * index);
        at = PutNumber(PutNumber(PutNumber(PutNumber(at, 16), 0), 0), 0);
        at = PutNumber(at, WLAN_INFRASTRUCTURE);
        at = PutBytes(at, rates, sizeof(rates));
    }
    networks->Length = (ULONG)(at - networks->Data);
}

/*---------------------------------------------------------------------------
  The miniport's routines.
---------------------------------------------------------------------------*/
static NDIS_RESULT __stdcall Initialize(NDIS_RESULT *openError, ULONG *selectedMedium, const ULONG *media, ULONG mediaCount, PVOID adapter,
                                        PVOID configuration)
{
    ULONG index;
    (void)openError; (void)configuration;
    for (index = 0; index < mediaCount && media[index] != NDIS_MEDIUM_802_3; index++) { }
    if (index == mediaCount) return NDIS_UNSUPPORTED_MEDIA;
    *selectedMedium = index;
    NdisMSetAttributesEx(adapter, g_answers, 0, 0, NDIS_INTERFACE_INTERNAL);
    return NDIS_SUCCESS;
}

static void __stdcall Halt(PVOID context) { (void)context; }

static NDIS_RESULT __stdcall Reset(BOOLEAN *addressingReset, PVOID context)
{
    (void)context;
    *addressingReset = FALSE;
    return NDIS_SUCCESS;
}

static NDIS_RESULT __stdcall Send(PVOID context, PVOID packet, ULONG flags) { (void)context; (void)packet; (void)flags; return NDIS_SUCCESS; }

static NDIS_RESULT __stdcall QueryInformation(PVOID context, ULONG oid, UCHAR *buffer, ULONG length, ULONG *written, ULONG *needed)
{
    const ANSWER *answer = AnswerTo(oid);
    ULONG index;
    (void)context;
    *written = *needed = 0;
    if (oid == OID_GEN_SUPPORTED_LIST) {
        *needed = ANSWER_COUNT * sizeof(ULONG);
        if (length < *needed) return NDIS_BUFFER_TOO_SHORT;
        for (index = 0; index < ANSWER_COUNT; index++) ((ULONG *)buffer)[index] = g_answers[index].Oid;
        *written = *needed;
        return NDIS_SUCCESS;
    }
    if (answer == NULL || !answer->MayBeRead) return NDIS_INVALID_OID;
    *needed = answer->Length;
    if (length < answer->Length) return NDIS_BUFFER_TOO_SHORT;
    memcpy(buffer, answer->Data, answer->Length);
    *written = answer->Length;
    return NDIS_SUCCESS;
}

static NDIS_RESULT __stdcall SetInformation(PVOID context, ULONG oid, const UCHAR *buffer, ULONG length, ULONG *read, ULONG *needed)
{
    ANSWER *answer = AnswerTo(oid);
    ULONG longest;
    (void)context;
    *read = *needed = 0;
    if (answer == NULL || !answer->MayBeSet) return NDIS_INVALID_OID;
    longest = answer->LongestLength != 0 ? answer->LongestLength : answer->Length;
    if (length > longest) {
        *needed = longest;
        return NDIS_INVALID_LENGTH;
    }
    memcpy(answer->Data, buffer, length);
    answer->Length = length;
    *read = length;
    return NDIS_SUCCESS;
}

NTSTATUS __stdcall DriverEntry(PVOID driverObject, PVOID registryPath)
{
    MINIPORT_ROUTINES routines;
    PVOID wrapper = NULL;
    NDIS_RESULT result;
    FillAnswers();
    NdisInitializeWrapper(&wrapper, driverObject, registryPath, NULL);
    if (wrapper == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    memset(&routines, 0, sizeof(routines));
    routines.MajorVersion = 5;
    routines.Initialize = (PVOID)Initialize;
    routines.Halt = (PVOID)Halt;
    routines.Reset = (PVOID)Reset;
    routines.Send = (PVOID)Send;
    routines.QueryInformation = (PVOID)QueryInformation;
    routines.SetInformation = (PVOID)SetInformation;
    result = NdisMRegisterMiniport(wrapper, &routines, sizeof(routines));
    if (result != NDIS_SUCCESS) NdisTerminateWrapper(wrapper, NULL);
    return result;
}
