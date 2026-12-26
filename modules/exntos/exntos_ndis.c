/*============================================================================
 * exntos_ndis.c -- Windows XP's NDIS library routines for network drivers
 *                  built for Windows XP, published in Windows 2000's
 *                  ndis.sys.
 *
 * WHY
 * ---
 * Network miniports, intermediate drivers and protocols import NDIS from
 * ndis.sys. Windows XP's NDIS 5.1 added five routines BlackWingCat's extended
 * kernel also adds to Windows 2000's ndis.sys; a driver built for Windows XP
 * that imports one of them does not load. This file gives them, with Windows
 * XP's code over Windows 2000's NDIS 5.0 structures.
 *
 * WHAT WINDOWS XP DOES (ndis.sys 5.1.2600.5512, read with its symbols)
 * --------------------------------------------------------------------
 *   NdisSetTimerEx(Timer, MillisecondsToDelay, FunctionContext)
 *       stores FunctionContext as the timer's DPC context (the second
 *       argument its timer function receives), then sets the timer as
 *       NdisSetTimer does: NdisMSetTimer for a miniport's timer, else
 *       KeSetTimer for the delay in 100-ns units, relative.
 *   NdisPacketSize(ProtocolReservedSize)
 *       the bytes NDIS allocates for a packet: the NDIS_PACKET up to its
 *       ProtocolReserved area plus that area, 8-byte aligned, then the
 *       out-of-band data and the packet extension, and Windows XP's packet
 *       stacks.
 *   NdisMGetDmaAlignment(MiniportAdapterHandle)
 *       the miniport's DMA adapter's GetDmaAlignment, 0 without an adapter.
 *   NdisQueryPendingIOCount(NdisBindingHandle, IoCount)
 *       under the open's spin lock: NDIS_STATUS_CLOSING (and 0) for an open
 *       that is closing, else the open's references less its address-family
 *       references and the open's own one -- the sends and requests still
 *       outstanding on the binding.
 *   NdisDeregisterTdiCallBack()
 *       forgets the two routines NdisRegisterTdiCallBack recorded.
 *
 * ON WINDOWS 2000 (ndis.sys 5.0.2195, read from its own code)
 * -----------------------------------------------------------
 * NdisSetTimerEx: Windows 2000's NdisSetTimer is Windows XP's second step
 * (miniport timers to NdisMSetTimer, others to KeSetTimer), so the routine
 * is Windows XP's: the context, then Windows 2000's own NdisSetTimer. The
 * NDIS_TIMER is ndis.h's (a KTIMER, then the KDPC): the context is at +38h.
 *
 * NdisPacketSize: Windows 2000's packet pools (NdisAllocatePacketPool[Ex]'s
 * allocator) give each packet ((ProtocolReservedSize + 7) & ~7) + 84h bytes
 * -- the same packet, out-of-band data and extension, and no packet stacks
 * (Windows 2000 has none). The constant is read from that allocator's code
 * ("lea ebx, [eax+7]; and ebx, 0FFF8h; ...; add ebx, imm32"), reached
 * through NdisAllocatePacketPoolEx.
 *
 * NdisMGetDmaAlignment: Windows 2000 keeps the miniport's DMA adapter at
 * another place of the NDIS_MINIPORT_BLOCK, the one its own
 * NdisMAllocateSharedMemory tests first ("cmp dword ptr [esi+disp32], 0");
 * the offset is read from that instruction.
 *
 * NdisQueryPendingIOCount: Windows 2000's binding handle is the protocol's
 * NDIS_OPEN_BLOCK; for a miniport its MacBindingHandle (+4) is the
 * miniport's open (Windows 2000's NDIS_M_OPEN_BLOCK, which points back at
 * the binding at +8) and its AdapterHandle (+8) the miniport (whose first
 * word, NullValue, is 0 -- how Windows 2000 tells a miniport from an NDIS 3
 * MAC). The miniport's open has its flags at +18h (closing: the top bit),
 * its spin lock at +20h and its references at +24h, read from the routine
 * NdisCloseAdapter closes a miniport's open with. Windows 2000 counts no
 * address-family references apart: NdisClOpenAddressFamily takes one
 * reference on the client's open and one on the call manager's
 * (NDIS_CO_AF_BLOCK: ClientOpen +6Ch, CallMgrOpen +14h) and
 * NdisCmOpenAddressFamilyComplete links the family into the client open's
 * list (+68h, linked through the family's first word). Windows XP's
 * address-family references are those same two per family, so they are
 * counted here from the lists of the miniport's opens (its open queue +1Ch,
 * linked through +14h), under the miniport's spin lock (+30h) -- the lock
 * Windows 2000 changes those lists under. A family whose opening has not
 * completed holds its references before it is on a list, so while it opens
 * it counts here as outstanding I/O; Windows XP counts it at once. Each
 * layout is checked against the code it was read from when the names are
 * published, and each binding against the back pointer and the miniport's
 * NullValue when the routine is called; an NDIS 3 MAC's binding (Windows
 * XP has none) is answered NDIS_STATUS_NOT_SUPPORTED.
 *
 * NdisDeregisterTdiCallBack: Windows 2000's NdisRegisterTdiCallBack records
 * the two routines in two words of ndis.sys's data, read from its code
 * ("cmp dword ptr [A], 0; jne; mov eax, [esp+4]; mov [A], eax" for each).
 *============================================================================*/
#include "exntos.h"

#define NDIS_STATUS_SUCCESS_VALUE           ((NTSTATUS)0x00000000L)
#define NDIS_STATUS_CLOSING_VALUE           ((NTSTATUS)0xC0010002L)
#define NDIS_STATUS_NOT_SUPPORTED_VALUE     ((NTSTATUS)0xC00000BBL)

/* NDIS_TIMER (ndis.h): KTIMER Timer (0x28 bytes), KDPC Dpc. */
#define NDIS_TIMER_DPC_DEFERRED_CONTEXT     0x38

/* DMA_ADAPTER and DMA_OPERATIONS (wdm.h). */
#define DMA_ADAPTER_OPERATIONS              0x04
#define DMA_OPERATIONS_GET_DMA_ALIGNMENT    0x24
typedef ULONG (__stdcall *GET_DMA_ALIGNMENT)(PVOID dmaAdapter);

/* Windows 2000's open, miniport and address-family layout (see above). */
#define OPEN_MAC_BINDING_HANDLE             0x04    /* NDIS_OPEN_BLOCK              */
#define OPEN_ADAPTER_HANDLE                 0x08
#define MINIPORT_NULL_VALUE                 0x00    /* NDIS_MINIPORT_BLOCK          */
#define MINIPORT_OPEN_QUEUE                 0x1C
#define MINIPORT_SPIN_LOCK                  0x30
#define M_OPEN_MINIPORT                     0x00    /* NDIS_M_OPEN_BLOCK            */
#define M_OPEN_BINDING                      0x08
#define M_OPEN_NEXT_OPEN                    0x14
#define M_OPEN_FLAGS                        0x18
#define M_OPEN_CLOSING                      0x80000000UL
#define M_OPEN_SPIN_LOCK                    0x20
#define M_OPEN_REFERENCES                   0x24
#define M_OPEN_ADDRESS_FAMILIES             0x68
#define AF_NEXT                             0x00    /* NDIS_CO_AF_BLOCK             */
#define AF_CALL_MANAGER_OPEN                0x14
#define AF_CLIENT_OPEN                      0x6C

typedef void (__stdcall *NDIS_SET_TIMER)(PVOID ndisTimer, ULONG millisecondsToDelay);

static NDIS_SET_TIMER g_ndisSetTimer;           /* Windows 2000's own NdisSetTimer         */
static ULONG          g_packetOverheadBytes;    /* a packet's bytes beside ProtocolReserved */
static ULONG          g_dmaAdapterOffset;       /* the miniport's DMA adapter              */
static BOOLEAN        g_openLayoutKnown;
static PVOID volatile *g_tdiRegisterCallback;   /* the two words NdisRegisterTdiCallBack   */
static PVOID volatile *g_tdiPnPHandler;         /* sets                                     */

/*============================================================================
 * The routines.
 *==========================================================================*/
void __stdcall ExnNdisSetTimerEx(PVOID ndisTimer, ULONG millisecondsToDelay, PVOID functionContext)
{
    *(PVOID *)((UCHAR *)ndisTimer + NDIS_TIMER_DPC_DEFERRED_CONTEXT) = functionContext;
    g_ndisSetTimer(ndisTimer, millisecondsToDelay);
}

ULONG __stdcall ExnNdisPacketSize(ULONG protocolReservedSize)
{
    return ((protocolReservedSize + 7) & ~7UL) + g_packetOverheadBytes;
}

ULONG __stdcall ExnNdisMGetDmaAlignment(PVOID miniportAdapterHandle)
{
    UCHAR *dmaAdapter = *(UCHAR **)((UCHAR *)miniportAdapterHandle + g_dmaAdapterOffset);
    UCHAR *operations;
    if (dmaAdapter == NULL) return 0;
    operations = *(UCHAR **)(dmaAdapter + DMA_ADAPTER_OPERATIONS);
    return (*(GET_DMA_ALIGNMENT *)(operations + DMA_OPERATIONS_GET_DMA_ALIGNMENT))(dmaAdapter);
}

/* The miniport's open of a binding, or NULL for an NDIS 3 MAC's binding (or
   anything else). */
static UCHAR *MiniportOpenOf(UCHAR *binding, UCHAR **miniport)
{
    UCHAR *miniportOpen, *adapter;
    if (binding == NULL || !MmIsAddressValid(binding)) return NULL;
    miniportOpen = *(UCHAR **)(binding + OPEN_MAC_BINDING_HANDLE);
    adapter = *(UCHAR **)(binding + OPEN_ADAPTER_HANDLE);
    if (miniportOpen == NULL || adapter == NULL || !MmIsAddressValid(miniportOpen) || !MmIsAddressValid(adapter))
        return NULL;
    if (*(PVOID *)(adapter + MINIPORT_NULL_VALUE) != NULL) return NULL;           /* an NDIS 3 MAC */
    if (*(UCHAR **)(miniportOpen + M_OPEN_BINDING) != binding ||
        *(UCHAR **)(miniportOpen + M_OPEN_MINIPORT) != adapter)
        return NULL;
    *miniport = adapter;
    return miniportOpen;
}

/* Windows XP's address-family references of a miniport's open: one for each
   family it opened as the client and one for each it serves as the call
   manager. */
static LONG AddressFamilyReferencesOf(UCHAR *miniport, UCHAR *miniportOpen)
{
    LONG references = 0;
    UCHAR *open, *family;
    KIRQL oldIrql = KfAcquireSpinLock((KSPIN_LOCK *)(miniport + MINIPORT_SPIN_LOCK));
    for (open = *(UCHAR **)(miniport + MINIPORT_OPEN_QUEUE); open != NULL;
         open = *(UCHAR **)(open + M_OPEN_NEXT_OPEN)) {
        for (family = *(UCHAR **)(open + M_OPEN_ADDRESS_FAMILIES); family != NULL;
             family = *(UCHAR **)(family + AF_NEXT)) {
            if (*(UCHAR **)(family + AF_CLIENT_OPEN) == miniportOpen) references++;
            if (*(UCHAR **)(family + AF_CALL_MANAGER_OPEN) == miniportOpen) references++;
        }
    }
    KfReleaseSpinLock((KSPIN_LOCK *)(miniport + MINIPORT_SPIN_LOCK), oldIrql);
    return references;
}

NTSTATUS __stdcall ExnNdisQueryPendingIOCount(PVOID ndisBindingHandle, ULONG *ioCount)
{
    UCHAR *miniport = NULL;
    UCHAR *miniportOpen = MiniportOpenOf((UCHAR *)ndisBindingHandle, &miniport);
    LONG familyReferences;
    NTSTATUS status;
    KIRQL oldIrql;

    if (miniportOpen == NULL) {
        *ioCount = 0;
        return NDIS_STATUS_NOT_SUPPORTED_VALUE;
    }
    familyReferences = AddressFamilyReferencesOf(miniport, miniportOpen);
    oldIrql = KfAcquireSpinLock((KSPIN_LOCK *)(miniportOpen + M_OPEN_SPIN_LOCK));
    if (*(ULONG *)(miniportOpen + M_OPEN_FLAGS) & M_OPEN_CLOSING) {
        *ioCount = 0;
        status = NDIS_STATUS_CLOSING_VALUE;
    } else {
        *ioCount = (ULONG)(*(LONG *)(miniportOpen + M_OPEN_REFERENCES) - familyReferences - 1);
        status = NDIS_STATUS_SUCCESS_VALUE;
    }
    KfReleaseSpinLock((KSPIN_LOCK *)(miniportOpen + M_OPEN_SPIN_LOCK), oldIrql);
    return status;
}

void __stdcall ExnNdisDeregisterTdiCallBack(void)
{
    *g_tdiRegisterCallback = NULL;
    *g_tdiPnPHandler = NULL;
}

/*============================================================================
 * The layout, read from ndis.sys's own code when its names are published.
 *==========================================================================*/

/* The offset of `sequence` (wildcard bytes 0x100+) in `code`'s first
   `length` bytes, or -1. */
#define ANY_BYTE 0x100
static LONG FindSequence(const UCHAR *code, ULONG length, const USHORT *sequence, ULONG sequenceLength)
{
    ULONG offset, index;
    if (code == NULL || !MmIsAddressValid((PVOID)code) || !MmIsAddressValid((PVOID)(code + length - 1))) return -1;
    for (offset = 0; offset + sequenceLength <= length; offset++) {
        for (index = 0; index < sequenceLength; index++)
            if (sequence[index] != ANY_BYTE && code[offset + index] != (UCHAR)sequence[index]) break;
        if (index == sequenceLength) return (LONG)offset;
    }
    return -1;
}

/* The target of each relative call (E8) in `code`'s first `length` bytes,
   for `test`; the first one it accepts. */
static const UCHAR *FindCalledRoutine(const UCHAR *code, ULONG length, BOOLEAN (*test)(const UCHAR *routine))
{
    ULONG offset;
    if (code == NULL || !MmIsAddressValid((PVOID)code) || !MmIsAddressValid((PVOID)(code + length + 4))) return NULL;
    for (offset = 0; offset < length; offset++) {
        const UCHAR *target;
        if (code[offset] != 0xE8) continue;
        target = code + offset + 5 + *(const LONG *)(code + offset + 1);
        if (MmIsAddressValid((PVOID)target) && test(target)) return target;
    }
    return NULL;
}

static BOOLEAN IsPacketPoolAllocator(const UCHAR *routine)
{
    static const USHORT kAlignReserved[] = { 0x81, 0xE3, 0xF8, 0xFF, 0x00, 0x00 };      /* and ebx, 0FFF8h  */
    static const USHORT kRoundUp[]       = { 0x8D, 0x58, 0x07 };                       /* lea ebx, [eax+7] */
    static const USHORT kAddOverhead[]   = { 0x81, 0xC3 };                             /* add ebx, imm32   */
    LONG align = FindSequence(routine, 0x100, kAlignReserved, 6), round, add;
    if (align < 0) return FALSE;
    round = FindSequence(routine + (align > 16 ? align - 16 : 0), 16, kRoundUp, 3);
    add = FindSequence(routine + align + 6, 16, kAddOverhead, 2);
    if (round < 0 || add < 0) return FALSE;
    g_packetOverheadBytes = *(const ULONG *)(routine + align + 6 + add + 2);
    return g_packetOverheadBytes >= 0x40 && g_packetOverheadBytes < 0x400;
}

static BOOLEAN IsMiniportOpenKiller(const UCHAR *routine)
{
    static const USHORT kAdapterOfOpen[]   = { 0x8B, 0x73, 0x08 };                     /* mov esi, [ebx+8]          */
    static const USHORT kMiniportLock[]    = { 0x8D, 0x4E, 0x30, 0xFF, 0x15 };         /* lea ecx, [esi+30h]; call  */
    static const USHORT kOpenQueue[]       = { 0x8B, 0x7E, 0x1C };                     /* mov edi, [esi+1Ch]        */
    static const USHORT kFindOpen[]        = { 0x39, 0x5F, 0x08, 0x74, ANY_BYTE,       /* cmp [edi+8], ebx; je      */
                                               0x8B, 0x7F, 0x14 };                     /* mov edi, [edi+14h]        */
    static const USHORT kMarkClosing[]     = { 0x8D, 0x4F, 0x20, 0xFF, 0xD3,           /* lea ecx, [edi+20h]; call  */
                                               0x80, 0x4F, 0x1B, 0x80,                 /* or byte [edi+1Bh], 80h    */
                                               0x8D, 0x4F, 0x20 };                     /* lea ecx, [edi+20h]        */
    static const USHORT kDropReference[]   = { 0x8D, 0x4F, 0x24, 0xFF, 0x15 };         /* lea ecx, [edi+24h]; call  */
    return FindSequence(routine, 0x20, kAdapterOfOpen, 3) >= 0 &&
           FindSequence(routine, 0x40, kMiniportLock, 5) >= 0 &&
           FindSequence(routine, 0x60, kOpenQueue, 3) >= 0 &&
           FindSequence(routine, 0x80, kFindOpen, 8) >= 0 &&
           FindSequence(routine, 0xC0, kMarkClosing, 12) >= 0 &&
           FindSequence(routine, 0x280, kDropReference, 5) >= 0;
}

static BOOLEAN LearnOpenLayout(EXN_LIBRARY_EXPORT_LOOKUP exportOf)
{
    static const USHORT kLinkFamily[]      = { 0x8B, ANY_BYTE, 0x68, 0x89, ANY_BYTE, 0x89, ANY_BYTE, 0x68 };
    static const USHORT kClientOpen[]      = { 0x89, ANY_BYTE, 0x0C,                   /* mov [af+0Ch], miniport    */
                                               0x89, ANY_BYTE, 0x6C };                 /* mov [af+6Ch], client open */
    static const USHORT kReferenceOpens[]  = { 0x89, ANY_BYTE, 0x14,                   /* mov [af+14h], cm open     */
                                               0x8B, ANY_BYTE, ANY_BYTE,               /* mov eax, [ebp+10h]        */
                                               0x83, 0xC1, 0x24 };                     /* add ecx, 24h (References) */
    const UCHAR *closeAdapter = (const UCHAR *)exportOf("NdisCloseAdapter");
    const UCHAR *openComplete = (const UCHAR *)exportOf("NdisCmOpenAddressFamilyComplete");
    const UCHAR *openFamily = (const UCHAR *)exportOf("NdisClOpenAddressFamily");
    return FindCalledRoutine(closeAdapter, 0x100, IsMiniportOpenKiller) != NULL &&
           FindSequence(openComplete, 0x80, kLinkFamily, 8) >= 0 &&
           FindSequence(openFamily, 0x180, kClientOpen, 6) >= 0 &&
           FindSequence(openFamily, 0x180, kReferenceOpens, 9) >= 0;
}

static BOOLEAN LearnDmaAdapterOffset(EXN_LIBRARY_EXPORT_LOOKUP exportOf)
{
    static const USHORT kTestDmaAdapter[] = { 0x83, 0xBE, ANY_BYTE, ANY_BYTE, 0x00, 0x00, 0x00 };  /* cmp [esi+d32], 0 */
    const UCHAR *allocateShared = (const UCHAR *)exportOf("NdisMAllocateSharedMemory");
    LONG at = FindSequence(allocateShared, 0x30, kTestDmaAdapter, 7);
    if (at < 0) return FALSE;
    g_dmaAdapterOffset = *(const ULONG *)(allocateShared + at + 2);
    return g_dmaAdapterOffset >= 0x40 && g_dmaAdapterOffset < 0x1000;
}

static BOOLEAN LearnTdiCallbackWords(EXN_LIBRARY_EXPORT_LOOKUP exportOf)
{
    /* cmp dword ptr [A], 0 / jne +9 / mov eax, [esp+4] / mov [A], eax, then
       the same for B with [esp+8], then ret 8. */
    static const USHORT kRecordBoth[] = {
        0x83, 0x3D, ANY_BYTE, ANY_BYTE, ANY_BYTE, ANY_BYTE, 0x00, 0x75, 0x09,
        0x8B, 0x44, 0x24, 0x04, 0xA3, ANY_BYTE, ANY_BYTE, ANY_BYTE, ANY_BYTE,
        0x83, 0x3D, ANY_BYTE, ANY_BYTE, ANY_BYTE, ANY_BYTE, 0x00, 0x75, 0x09,
        0x8B, 0x44, 0x24, 0x08, 0xA3, ANY_BYTE, ANY_BYTE, ANY_BYTE, ANY_BYTE,
        0xC2, 0x08, 0x00 };
    const UCHAR *code = (const UCHAR *)exportOf("NdisRegisterTdiCallBack");
    LONG at = FindSequence(code, 0x30, kRecordBoth, sizeof(kRecordBoth) / sizeof(kRecordBoth[0]));
    ULONG first, second;
    if (at < 0) return FALSE;
    code += at;
    first = *(const ULONG *)(code + 2);
    second = *(const ULONG *)(code + 20);
    if (first != *(const ULONG *)(code + 14) || second != *(const ULONG *)(code + 32)) return FALSE;
    if (!MmIsAddressValid((PVOID)first) || !MmIsAddressValid((PVOID)second)) return FALSE;
    g_tdiRegisterCallback = (PVOID volatile *)first;
    g_tdiPnPHandler = (PVOID volatile *)second;
    return TRUE;
}

static BOOLEAN g_setTimerKnown, g_packetSizeKnown, g_dmaAlignmentKnown, g_tdiWordsKnown;

void ExnLearnNdisLayout(EXN_LIBRARY_EXPORT_LOOKUP exportOf)
{
    g_ndisSetTimer = (NDIS_SET_TIMER)exportOf("NdisSetTimer");
    g_setTimerKnown = g_ndisSetTimer != NULL;
    g_packetSizeKnown = FindCalledRoutine((const UCHAR *)exportOf("NdisAllocatePacketPoolEx"), 0x60,
                                          IsPacketPoolAllocator) != NULL;
    g_dmaAlignmentKnown = LearnDmaAdapterOffset(exportOf);
    g_openLayoutKnown = LearnOpenLayout(exportOf);
    g_tdiWordsKnown = LearnTdiCallbackWords(exportOf);
}

BOOLEAN ExnNdisSetTimerExAvailable(void)       { return g_setTimerKnown; }
BOOLEAN ExnNdisPacketSizeAvailable(void)       { return g_packetSizeKnown; }
BOOLEAN ExnNdisDmaAlignmentAvailable(void)     { return g_dmaAlignmentKnown; }
BOOLEAN ExnNdisPendingIoCountAvailable(void)   { return g_openLayoutKnown; }
BOOLEAN ExnNdisTdiDeregisterAvailable(void)    { return g_tdiWordsKnown; }
