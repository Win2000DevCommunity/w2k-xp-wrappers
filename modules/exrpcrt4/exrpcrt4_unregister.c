/*===========================================================================
  exrpcrt4_unregister.c -- RpcServerUnregisterIfEx: Windows XP's, over
  Windows 2000's RPC runtime.

  WHO NEEDS IT
    Windows XP's rpcrt4 exports it and Windows 2000's does not. The .NET
    Framework's WPF imports it statically: milcore.dll (3.0) and
    WPFFontCache_v0400.exe (4.0), the font cache service, unregister their
    RPC interfaces with it -- without the name neither can load.

  WHAT WINDOWS XP DOES (rpcrt4 5.1.2600.5512, RpcServerUnregisterIfEx 77EB8FE1)
    1. PerformRpcInitialization when the runtime has not run yet; its failure
       is the answer.
    2. A NULL interface: ERROR_INVALID_PARAMETER.
    3. RpcServerUnregisterIf(IfSpec, MgrTypeUuid, TRUE): the interface is
       unregistered and its calls in progress are waited for; a failure (an
       unknown interface: RPC_S_UNKNOWN_IF) is the answer.
    4. RPC_SERVER::EnumerateAndCallEachAddress: on every connection-oriented
       (ncacn_*: OSF_ADDRESS) and local (ncalrpc: LRPC_ADDRESS) address, on
       every association, the context handles whose guard is
       &IfSpec->InterfaceId -- the strict context handles of this interface
       (MIDL's [strict_context_handle]) -- are destroyed
       (DestroyContextHandlesForGuard 77E881C6): taken off the association
       and marked deleted and "run down when released"; one no call is using
       is run down at once when RundownContextHandles asks (the rundown routine
       with the handle's context, under RpcTryExcept with I_RpcExceptionFilter
       -- NDRSRundownContextHandle 77EA12C1) and freed; one a call is using is
       run down -- whatever RundownContextHandles says -- and freed when the
       last call using it ends (FinishUsingContextHandle 77E7D419). Datagram
       addresses (ncadg_*) keep RPC_ADDRESS's empty
       DestroyContextHandlesForInterface: their context handles are left.
    5. RPC_S_OK.

  WINDOWS 2000'S RUNTIME (rpcrt4 5.0.2195.7020, Update Rollup 1)
    Windows 2000 has the same objects and the same guard -- its NDR gives a
    strict context handle the guard &RPC_SERVER_INTERFACE.InterfaceId
    (NdrServerContextNewUnmarshall 77D5DDB1) -- but no code that destroys a
    server's context handles while their association lives: they are run
    down only when the association closes (the NDR's association rundown,
    77D4A6D4). This file is step 4 for Windows 2000, walking the runtime's own
    structures exactly as Windows XP walks its own:

      GlobalRpcServer (RPC_SERVER)       its addresses: a SIMPLE_DICT at +24h,
                                         guarded by the server mutex at +128h
      OSF_ADDRESS (vtable 77D5C320)      eight association buckets: SIMPLE_DICTs
                                         at +5Ch (1Ch apart), each guarded by
                                         a critical section at +13Ch (18h apart);
                                         an association's bucket is its group
                                         id (+20h) & 7
      LRPC_ADDRESS (vtable 77D46EA8)     its associations: a SIMPLE_DICT at +68h,
                                         guarded by the address mutex at +40h
      association (ASSOCIATION_HANDLE)   the context the NDR monitors it with
                                         (I_RpcMonitorAssociation): the rundown
                                         routine at +10h, the context at +18h;
                                         its reference count at +1Ch (an OSF
                                         association's connection count)
      the NDR's association context      a mutex (I_RPC_MUTEX), then the first
                                         and the last of the server context
                                         records (doubly linked)
      a server context record (48h)      next +0, previous +4, the user's
                                         context +8, its rundown routine +0Ch,
                                         the guard +10h, the wire handle +14h,
                                         the serialization lock +28h (a
                                         serialized handle's: an event, the
                                         holders, the owner thread), the calls
                                         holding it +30h (serialized handles)

    An association is held while it is visited -- its reference count raised
    under its own lock and given back through Windows 2000's own release
    (OSF_ASSOCIATION::RemoveConnection 77D56B91,
    LRPC_ADDRESS::DereferenceAssociation 77D5EC9E), which close it when the
    client has gone meanwhile, exactly as Windows XP's walk holds and releases
    them. The records are changed under the association context's mutex, as
    the NDR changes them, and a record is freed the way the NDR frees one (its
    lock's event closed, the lock and the record given back with I_RpcFree).

    A record a call is holding stays where it is, its guard replaced with a
    marker of this call: no call can take it any more (the NDR refuses a
    handle whose guard is not the interface's), and it is run down and freed
    as soon as the last holder lets it go -- the moment Windows XP's
    FinishUsingContextHandle runs it down. Windows 2000's own release frees a
    record only when the NDR closed it, so the walk waits for the holders
    here, which Windows XP's does not need to; after step 3 waited for the
    interface's calls, a holder can only be a call finishing its NDR
    clean-up, so the wait is a scheduling interval at most.

  WHAT IS CHECKED BEFORE THE WALK
    The structures are Windows 2000 Update Rollup 1's rpcrt4 (5.0.2195.7020),
    the only rpcrt4 the augmented system DLL set is built from (the forwarder
    that leads here exists in no other). The walk runs only when the running
    rpcrt4 is that version, the runtime's routines it uses start as they do in
    that build and every object it touches carries the class's vtable -- an
    object of any other class (a datagram address, a future one) is passed by,
    as Windows XP passes a datagram address by. Should the runtime ever be
    another build, the interface is still unregistered (steps 1-3) and its
    context handles are run down when their associations close, Windows 2000's
    own behaviour.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  kernel32 and the RPC runtime's types.
---------------------------------------------------------------------------*/
__declspec(dllimport) HANDLE  WINAPI GetModuleHandleW(const WCHAR *moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HANDLE module, const char *procedureName);
__declspec(dllimport) HANDLE  WINAPI FindResourceW(HANDLE module, const WCHAR *name, const WCHAR *type);
__declspec(dllimport) HANDLE  WINAPI LoadResource(HANDLE module, HANDLE resourceInfo);
__declspec(dllimport) PVOID   WINAPI LockResource(HANDLE resourceData);
__declspec(dllimport) DWORD   WINAPI SizeofResource(HANDLE module, HANDLE resourceInfo);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE object);
__declspec(dllimport) void    WINAPI EnterCriticalSection(void *criticalSection);
__declspec(dllimport) void    WINAPI LeaveCriticalSection(void *criticalSection);

/* The I_RpcExceptionFilter this module publishes for Windows 2000 (exrpcrt4.c):
   Windows XP's list of the exceptions RPC never swallows. */
int WINAPI ExRpcrt4_I_RpcExceptionFilter(ULONG ExceptionCode);

typedef LONG  RPC_STATUS;
typedef PVOID RPC_IF_HANDLE;

#define RPC_S_OK                    0L
#define ERROR_INVALID_PARAMETER_    87L
#define ERROR_PROC_NOT_FOUND_       127L

/* RPC_SERVER_INTERFACE (rpcdcep.h) begins with its length; the interface's
   identity -- what a strict context handle's guard points at -- follows. */
#define RPC_SERVER_INTERFACE_INTERFACE_ID   0x04

typedef RPC_STATUS (WINAPI *PFN_RpcServerUnregisterIf)(RPC_IF_HANDLE ifSpec, void *managerTypeUuid,
                                                      unsigned int waitForCallsToComplete);
typedef RPC_STATUS (WINAPI *PFN_PerformRpcInitialization)(void);
typedef void       (WINAPI *PFN_I_RpcRequestMutex)(void **mutex);
typedef void       (WINAPI *PFN_I_RpcClearMutex)(void *mutex);
typedef void       (WINAPI *PFN_I_RpcFree)(void *memory);

/*---------------------------------------------------------------------------
  Windows 2000 Update Rollup 1's rpcrt4 (5.0.2195.7020): the build, the
  places in it this file relies on (relative to the image), and the layout
  of the objects it walks.
---------------------------------------------------------------------------*/
#define W2K_RPCRT4_FILE_VERSION_MS          0x00050000UL   /* 5.0           */
#define W2K_RPCRT4_FILE_VERSION_LS          0x08931B6CUL   /* 2195.7020     */

#define W2K_RVA_GLOBAL_RPC_SERVER           0x0007259CUL   /* RPC_SERVER *GlobalRpcServer          */
#define W2K_RVA_OSF_ADDRESS_VTABLE          0x0002C320UL   /* OSF_ADDRESS::`vftable'               */
#define W2K_RVA_LRPC_ADDRESS_VTABLE         0x00016EA8UL   /* LRPC_ADDRESS::`vftable'              */
#define W2K_RVA_OSF_ASSOCIATION_VTABLE      0x0002CA88UL   /* OSF_ASSOCIATION::`vftable'           */
#define W2K_RVA_LRPC_ASSOCIATION_VTABLE     0x0002CAC0UL   /* LRPC_SASSOCIATION::`vftable'         */
#define W2K_RVA_NDR_ASSOCIATION_RUNDOWN     0x0001A6D4UL   /* the NDR's association rundown        */
#define W2K_RVA_OSF_REMOVE_CONNECTION       0x00026B91UL   /* OSF_ASSOCIATION::RemoveConnection    */
#define W2K_RVA_LRPC_DEREFERENCE_ASSOCIATION 0x0002EC9EUL  /* LRPC_ADDRESS::DereferenceAssociation */

/* The first bytes of the runtime routines this file calls or compares with, as
   they are in that build -- the proof the places above are what they name. */
static const BYTE kNdrAssociationRundownStart[16] =
    { 0x8B,0xC0,0x56,0x57,0x8B,0x7C,0x24,0x0C,0x8B,0x77,0x04,0x85,0xF6,0x0F,0x85,0x27 };
static const BYTE kOsfRemoveConnectionStart[16] =
    { 0x8B,0xC0,0x56,0x8B,0xF1,0x57,0x8B,0x46,0x20,0x83,0xE0,0x07,0x8D,0x3C,0x40,0x8B };
static const BYTE kLrpcDereferenceAssociationStart[11] =
    { 0x8B,0xC0,0x53,0x56,0x8B,0xF1,0x57,0x8D,0x5E,0x40,0x53 };

#define W2K_MESSAGE_OBJECT_MAGIC            0x89ABCDEFUL   /* every runtime object's +4 */

/* SIMPLE_DICT: a slot array; a key is a slot's index. */
typedef struct W2K_SIMPLE_DICT {
    void   **Slots;              /* +00 the slot array                          */
    ULONG    SlotCount;          /* +04 its length                              */
    ULONG    ItemCount;          /* +08 slots in use                            */
    void    *InitialSlots[4];    /* +0C the first array                         */
} W2K_SIMPLE_DICT;

/* RPC_SERVER */
#define W2K_SERVER_ADDRESS_DICTIONARY       0x024          /* W2K_SIMPLE_DICT              */
#define W2K_SERVER_MUTEX                    0x128          /* CRITICAL_SECTION             */

/* OSF_ADDRESS (RPC_ADDRESS) */
#define W2K_OSF_ASSOCIATION_BUCKETS         8
#define W2K_OSF_BUCKET_DICTIONARIES         0x05C          /* W2K_SIMPLE_DICT [8]          */
#define W2K_OSF_BUCKET_MUTEXES              0x13C          /* CRITICAL_SECTION [8]         */
#define W2K_CRITICAL_SECTION_SIZE           0x18

/* LRPC_ADDRESS (RPC_ADDRESS) */
#define W2K_ADDRESS_MUTEX                   0x040          /* CRITICAL_SECTION             */
#define W2K_LRPC_ASSOCIATION_DICTIONARY     0x068          /* W2K_SIMPLE_DICT              */

/* The head every runtime object starts with (MESSAGE_OBJECT). */
typedef struct W2K_RUNTIME_OBJECT {
    const void *VirtualTable;    /* +00                                         */
    ULONG       Magic;           /* +04 W2K_MESSAGE_OBJECT_MAGIC                 */
    ULONG       ObjectType;      /* +08                                         */
} W2K_RUNTIME_OBJECT;

/* ASSOCIATION_HANDLE: the part of OSF_ASSOCIATION and LRPC_SASSOCIATION this
   file reads or holds the association by. */
typedef struct W2K_ASSOCIATION {
    W2K_RUNTIME_OBJECT Object;                     /* +00                              */
    ULONG       Reserved0C;                        /* +0C                              */
    PVOID       ContextRundown;                    /* +10 I_RpcMonitorAssociation's    */
    ULONG       Reserved14;                        /* +14                              */
    PVOID       Context;                           /* +18 I_RpcGetAssociationContext's */
    LONG        ReferenceCount;                    /* +1C (OSF: the connection count)  */
} W2K_ASSOCIATION;

/* The NDR's per-association context and its server context records. */
typedef struct W2K_CONTEXT_LOCK {
    HANDLE      Event;           /* +00 waited on by a second holder             */
    LONG        Holders;         /* +04                                         */
    DWORD       OwnerThread;     /* +08                                         */
} W2K_CONTEXT_LOCK;

typedef struct W2K_SERVER_CONTEXT {
    struct W2K_SERVER_CONTEXT *Next;               /* +00                              */
    struct W2K_SERVER_CONTEXT *Previous;           /* +04                              */
    PVOID       UserContext;                       /* +08 NDR_SCONTEXT's userContext    */
    void (WINAPI *UserRundown)(PVOID context);     /* +0C the handle's NDR_RUNDOWN      */
    const void *Guard;                             /* +10 CtxGuard                     */
    BYTE        WireHandle[20];                    /* +14 the handle's attributes, UUID */
    W2K_CONTEXT_LOCK *Lock;                        /* +28 a serialized handle's lock    */
    struct W2K_SERVER_CONTEXT *NextHeldByCall;     /* +2C the holding call's list       */
    LONG        Holders;                           /* +30 calls holding it (serialized) */
    LONG        Deleted;                           /* +34 closed while held             */
    ULONG       Flags;                             /* +38 serialization                 */
    ULONG       HasOwner;                          /* +3C                              */
    BYTE        Owner[8];                          /* +40                              */
} W2K_SERVER_CONTEXT;

typedef struct W2K_NDR_ASSOCIATION_CONTEXT {
    PVOID       Mutex;                             /* +00 I_RPC_MUTEX                  */
    W2K_SERVER_CONTEXT *First;                     /* +04                              */
    W2K_SERVER_CONTEXT *Last;                      /* +08                              */
} W2K_NDR_ASSOCIATION_CONTEXT;

typedef char W2K_SIMPLE_DICT_IS_1C_BYTES[sizeof(W2K_SIMPLE_DICT) == 0x1C ? 1 : -1];
typedef char W2K_ASSOCIATION_REFERENCE_AT_1C[__builtin_offsetof(W2K_ASSOCIATION, ReferenceCount) == 0x1C ? 1 : -1];
typedef char W2K_SERVER_CONTEXT_IS_48_BYTES[sizeof(W2K_SERVER_CONTEXT) == 0x48 ? 1 : -1];
typedef char W2K_SERVER_CONTEXT_LOCK_AT_28[__builtin_offsetof(W2K_SERVER_CONTEXT, Lock) == 0x28 ? 1 : -1];
typedef char W2K_SERVER_CONTEXT_HOLDERS_AT_30[__builtin_offsetof(W2K_SERVER_CONTEXT, Holders) == 0x30 ? 1 : -1];

/* Windows 2000's own releases (both thiscall: the object in ECX). */
typedef int  (__thiscall *PFN_OsfRemoveConnection)(W2K_ASSOCIATION *association);
typedef void (__thiscall *PFN_LrpcDereferenceAssociation)(void *address, W2K_ASSOCIATION *association);

/*---------------------------------------------------------------------------
  The runtime, located once.
---------------------------------------------------------------------------*/
typedef struct RUNTIME_ACCESS {
    PFN_RpcServerUnregisterIf       RpcServerUnregisterIf;
    PFN_PerformRpcInitialization    PerformRpcInitialization;
    PFN_I_RpcRequestMutex           I_RpcRequestMutex;
    PFN_I_RpcClearMutex             I_RpcClearMutex;
    PFN_I_RpcFree                   I_RpcFree;
    BOOL                            WalkPossible;       /* the build and its routines check out */
    void                          **GlobalRpcServer;
    const void                     *OsfAddressVirtualTable;
    const void                     *LrpcAddressVirtualTable;
    const void                     *OsfAssociationVirtualTable;
    const void                     *LrpcAssociationVirtualTable;
    const void                     *NdrAssociationRundown;
    PFN_OsfRemoveConnection         OsfRemoveConnection;
    PFN_LrpcDereferenceAssociation  LrpcDereferenceAssociation;
} RUNTIME_ACCESS;

static RUNTIME_ACCESS g_runtime;
static LONG volatile  g_runtimeLocated;      /* 0 not yet, 1 located (whatever the walk's verdict) */

static BOOL BytesEqual(const BYTE *first, const BYTE *second, ULONG count)
{
    ULONG index;
    for (index = 0; index < count; index++)
        if (first[index] != second[index]) return FALSE;
    return TRUE;
}

/* The file version in a loaded module's version resource (VS_FIXEDFILEINFO,
   found by its signature 0xFEEF04BD after the VS_VERSION_INFO header). */
#define RESOURCE_ID_VERSION_INFO    1      /* VS_VERSION_INFO's resource name */
#define RESOURCE_TYPE_VERSION       16     /* RT_VERSION                      */
#define VS_FIXEDFILEINFO_SIGNATURE  0xFEEF04BDUL

static BOOL ReadModuleFileVersion(HANDLE module, DWORD *versionMs, DWORD *versionLs)
{
    HANDLE information, data;
    const BYTE *block;
    DWORD size, offset;
    information = FindResourceW(module, (const WCHAR *)(ULONG_PTR)RESOURCE_ID_VERSION_INFO,
                                (const WCHAR *)(ULONG_PTR)RESOURCE_TYPE_VERSION);
    if (information == NULL) return FALSE;
    size = SizeofResource(module, information);
    data = LoadResource(module, information);
    block = data != NULL ? (const BYTE *)LockResource(data) : NULL;
    if (block == NULL) return FALSE;
    for (offset = 0; offset + 16 <= size; offset += 4) {
        if (*(const DWORD *)(block + offset) == VS_FIXEDFILEINFO_SIGNATURE) {
            *versionMs = *(const DWORD *)(block + offset + 8);
            *versionLs = *(const DWORD *)(block + offset + 12);
            return TRUE;
        }
    }
    return FALSE;
}

static void LocateRuntime(void)
{
    static const WCHAR kRpcrt4[] = { 'r','p','c','r','t','4','.','d','l','l',0 };
    HANDLE rpcrt4;
    const BYTE *image;
    DWORD versionMs = 0, versionLs = 0;
    RUNTIME_ACCESS located;

    if (g_runtimeLocated) return;
    {   /* no C runtime here: cleared field by field */
        BYTE *clear = (BYTE *)&located;
        ULONG index;
        for (index = 0; index < sizeof(located); index++) clear[index] = 0;
    }
    rpcrt4 = GetModuleHandleW(kRpcrt4);              /* loaded: it forwarded the call here */
    if (rpcrt4 != NULL) {
        located.RpcServerUnregisterIf    = (PFN_RpcServerUnregisterIf)GetProcAddress(rpcrt4, "RpcServerUnregisterIf");
        located.PerformRpcInitialization = (PFN_PerformRpcInitialization)GetProcAddress(rpcrt4, "PerformRpcInitialization");
        located.I_RpcRequestMutex        = (PFN_I_RpcRequestMutex)GetProcAddress(rpcrt4, "I_RpcRequestMutex");
        located.I_RpcClearMutex          = (PFN_I_RpcClearMutex)GetProcAddress(rpcrt4, "I_RpcClearMutex");
        located.I_RpcFree                = (PFN_I_RpcFree)GetProcAddress(rpcrt4, "I_RpcFree");

        image = (const BYTE *)rpcrt4;
        if (located.I_RpcRequestMutex != NULL && located.I_RpcClearMutex != NULL && located.I_RpcFree != NULL &&
            ReadModuleFileVersion(rpcrt4, &versionMs, &versionLs) &&
            versionMs == W2K_RPCRT4_FILE_VERSION_MS && versionLs == W2K_RPCRT4_FILE_VERSION_LS &&
            BytesEqual(image + W2K_RVA_NDR_ASSOCIATION_RUNDOWN, kNdrAssociationRundownStart,
                       sizeof(kNdrAssociationRundownStart)) &&
            BytesEqual(image + W2K_RVA_OSF_REMOVE_CONNECTION, kOsfRemoveConnectionStart,
                       sizeof(kOsfRemoveConnectionStart)) &&
            BytesEqual(image + W2K_RVA_LRPC_DEREFERENCE_ASSOCIATION, kLrpcDereferenceAssociationStart,
                       sizeof(kLrpcDereferenceAssociationStart))) {
            located.GlobalRpcServer             = (void **)(image + W2K_RVA_GLOBAL_RPC_SERVER);
            located.OsfAddressVirtualTable      = image + W2K_RVA_OSF_ADDRESS_VTABLE;
            located.LrpcAddressVirtualTable     = image + W2K_RVA_LRPC_ADDRESS_VTABLE;
            located.OsfAssociationVirtualTable  = image + W2K_RVA_OSF_ASSOCIATION_VTABLE;
            located.LrpcAssociationVirtualTable = image + W2K_RVA_LRPC_ASSOCIATION_VTABLE;
            located.NdrAssociationRundown       = image + W2K_RVA_NDR_ASSOCIATION_RUNDOWN;
            located.OsfRemoveConnection         = (PFN_OsfRemoveConnection)(image + W2K_RVA_OSF_REMOVE_CONNECTION);
            located.LrpcDereferenceAssociation  =
                (PFN_LrpcDereferenceAssociation)(image + W2K_RVA_LRPC_DEREFERENCE_ASSOCIATION);
            located.WalkPossible = TRUE;
        }
    }
    /* Every thread that gets here computes the same answer: the first to finish
       publishes it, the rest only read. */
    g_runtime = located;
    InterlockedExchange((LONG volatile *)&g_runtimeLocated, 1);
}

/*---------------------------------------------------------------------------
  One server context record: taken off its association, run down, freed --
  each step as Windows 2000's NDR does it.
---------------------------------------------------------------------------*/
static void UnlinkServerContext(W2K_NDR_ASSOCIATION_CONTEXT *context, W2K_SERVER_CONTEXT *record)
{
    if (record->Previous == NULL) context->First = record->Next;
    else                          record->Previous->Next = record->Next;
    if (record->Next == NULL)     context->Last = record->Previous;
    else                          record->Next->Previous = record->Previous;
}

static void __cdecl CallRundownRoutine(void *argument)
{
    W2K_SERVER_CONTEXT *record = (W2K_SERVER_CONTEXT *)argument;
    record->UserRundown(record->UserContext);
}

/* Windows XP's NDRSRundownContextHandle: the rundown routine with the user's
   context, when the handle has both, under RpcTryExcept with
   I_RpcExceptionFilter -- an exception the filter accepts ends the rundown,
   the fatal ones go on to the process's own handlers. */
static void RunDownServerContext(W2K_SERVER_CONTEXT *record)
{
    if (record->UserRundown == NULL || record->UserContext == NULL) return;
    ExCoreGuardedCallFiltered(CallRundownRoutine, record,
                              (EXCORE_EXCEPTION_FILTER)ExRpcrt4_I_RpcExceptionFilter);
}

static void FreeServerContext(W2K_SERVER_CONTEXT *record)
{
    W2K_CONTEXT_LOCK *lock = record->Lock;
    if (lock != NULL) {                              /* a serialized handle's */
        if (lock->Event != NULL) CloseHandle(lock->Event);
        g_runtime.I_RpcFree(lock);
    }
    g_runtime.I_RpcFree(record);
}

/*---------------------------------------------------------------------------
  The strict context handles of one interface on one association -- Windows
  XP's DestroyContextHandlesForGuard, over Windows 2000's NDR context.

  A record with the interface's guard that no call holds is taken off, run
  down when the caller asks and freed. One a call holds gets heldMarker as
  its guard (no new call can take it); it and every earlier-marked record
  the last holder has let go are taken off, run down -- always, as Windows XP
  runs down a handle destroyed while in use -- and freed. Returns how many
  marked records are still held.
---------------------------------------------------------------------------*/
static ULONG DestroyContextHandlesForGuard(W2K_NDR_ASSOCIATION_CONTEXT *context, const void *guard,
                                           BOOL runDown, const void *heldMarker)
{
    W2K_SERVER_CONTEXT *record, *next;
    ULONG stillHeld = 0;

    g_runtime.I_RpcRequestMutex(&context->Mutex);
    for (record = context->First; record != NULL; record = next) {
        BOOL runDownThisOne;
        next = record->Next;
        if (record->Guard == guard) {
            if (record->Holders > 0) {               /* a call is using it */
                record->Guard = heldMarker;
                stillHeld++;
                continue;
            }
            runDownThisOne = runDown;
        } else if (record->Guard == heldMarker) {
            if (record->Holders > 0) { stillHeld++; continue; }
            runDownThisOne = TRUE;                   /* destroyed while in use */
        } else {
            continue;                                /* another interface's, or not strict */
        }
        UnlinkServerContext(context, record);
        if (runDownThisOne) RunDownServerContext(record);
        FreeServerContext(record);
    }
    g_runtime.I_RpcClearMutex(context->Mutex);
    return stillHeld;
}

/* ASSOCIATION_HANDLE::DestroyContextHandlesForInterface: the association's NDR
   context, when the NDR is what monitors it, until none of its records of the
   interface is left. The association is held by the caller. */
static void DestroyContextHandlesOfAssociation(W2K_ASSOCIATION *association, const void *guard, BOOL runDown,
                                               const void *heldMarker)
{
    W2K_NDR_ASSOCIATION_CONTEXT *context;
    if (association->ContextRundown != g_runtime.NdrAssociationRundown) return;   /* not the NDR's */
    context = (W2K_NDR_ASSOCIATION_CONTEXT *)association->Context;
    if (context == NULL) return;                                                  /* no handles yet */
    while (DestroyContextHandlesForGuard(context, guard, runDown, heldMarker) != 0)
        Sleep(1);                                    /* the last holders finishing their calls */
}

/*---------------------------------------------------------------------------
  The associations of one address, each held while it is visited.

  The slots are read one at a time under the dictionary's lock: an
  association is held (its reference count raised) before the lock is let
  go, visited, and given back through Windows 2000's own release. A key is a
  slot's index and stays the association's for its life, so nothing is
  visited twice; an association that arrives meanwhile cannot hold a context
  handle of an interface that is no longer registered.
---------------------------------------------------------------------------*/
static W2K_ASSOCIATION *HoldAssociationInSlot(W2K_SIMPLE_DICT *dictionary, void *lock, ULONG slot,
                                              const void *virtualTable, BOOL *pastTheEnd)
{
    W2K_ASSOCIATION *association = NULL;
    EnterCriticalSection(lock);
    if (slot >= dictionary->SlotCount) {
        *pastTheEnd = TRUE;
    } else {
        association = (W2K_ASSOCIATION *)dictionary->Slots[slot];
        if (association != NULL &&
            (association->Object.VirtualTable != virtualTable || association->Object.Magic != W2K_MESSAGE_OBJECT_MAGIC))
            association = NULL;                      /* not an association of this kind: passed by */
        if (association != NULL) association->ReferenceCount++;
    }
    LeaveCriticalSection(lock);
    return association;
}

static void DestroyContextHandlesOnOsfAddress(BYTE *address, const void *guard, BOOL runDown, const void *heldMarker)
{
    ULONG bucket, slot;
    for (bucket = 0; bucket < W2K_OSF_ASSOCIATION_BUCKETS; bucket++) {
        W2K_SIMPLE_DICT *dictionary = (W2K_SIMPLE_DICT *)(address + W2K_OSF_BUCKET_DICTIONARIES +
                                                          bucket * sizeof(W2K_SIMPLE_DICT));
        void *lock = address + W2K_OSF_BUCKET_MUTEXES + bucket * W2K_CRITICAL_SECTION_SIZE;
        for (slot = 0; ; slot++) {
            BOOL pastTheEnd = FALSE;
            W2K_ASSOCIATION *association = HoldAssociationInSlot(dictionary, lock, slot,
                                                                 g_runtime.OsfAssociationVirtualTable, &pastTheEnd);
            if (pastTheEnd) break;
            if (association == NULL) continue;
            DestroyContextHandlesOfAssociation(association, guard, runDown, heldMarker);
            g_runtime.OsfRemoveConnection(association);     /* Windows 2000's release */
        }
    }
}

static void DestroyContextHandlesOnLrpcAddress(BYTE *address, const void *guard, BOOL runDown, const void *heldMarker)
{
    W2K_SIMPLE_DICT *dictionary = (W2K_SIMPLE_DICT *)(address + W2K_LRPC_ASSOCIATION_DICTIONARY);
    void *lock = address + W2K_ADDRESS_MUTEX;
    ULONG slot;
    for (slot = 0; ; slot++) {
        BOOL pastTheEnd = FALSE;
        W2K_ASSOCIATION *association = HoldAssociationInSlot(dictionary, lock, slot,
                                                             g_runtime.LrpcAssociationVirtualTable, &pastTheEnd);
        if (pastTheEnd) break;
        if (association == NULL) continue;
        DestroyContextHandlesOfAssociation(association, guard, runDown, heldMarker);
        g_runtime.LrpcDereferenceAssociation(address, association);   /* Windows 2000's release */
    }
}

/* RPC_SERVER::EnumerateAndCallEachAddress, the destroying callback: every
   address of the process's server, read one slot at a time under the server
   mutex (an address lives as long as the process). Datagram addresses -- and
   an object of any class this file does not know -- are passed by. */
static void DestroyContextHandlesOnEveryAddress(const void *guard, BOOL runDown, const void *heldMarker)
{
    BYTE *server = (BYTE *)*g_runtime.GlobalRpcServer;
    W2K_SIMPLE_DICT *addresses;
    void *serverMutex;
    ULONG slot;

    if (server == NULL) return;                       /* no server was ever made */
    addresses   = (W2K_SIMPLE_DICT *)(server + W2K_SERVER_ADDRESS_DICTIONARY);
    serverMutex = server + W2K_SERVER_MUTEX;
    for (slot = 0; ; slot++) {
        W2K_RUNTIME_OBJECT *address = NULL;
        BOOL pastTheEnd = FALSE;
        EnterCriticalSection(serverMutex);
        if (slot >= addresses->SlotCount) pastTheEnd = TRUE;
        else address = (W2K_RUNTIME_OBJECT *)addresses->Slots[slot];
        LeaveCriticalSection(serverMutex);
        if (pastTheEnd) break;
        if (address == NULL || address->Magic != W2K_MESSAGE_OBJECT_MAGIC) continue;
        if (address->VirtualTable == g_runtime.OsfAddressVirtualTable)
            DestroyContextHandlesOnOsfAddress((BYTE *)address, guard, runDown, heldMarker);
        else if (address->VirtualTable == g_runtime.LrpcAddressVirtualTable)
            DestroyContextHandlesOnLrpcAddress((BYTE *)address, guard, runDown, heldMarker);
    }
}

/*===========================================================================
  RpcServerUnregisterIfEx -- Windows XP's (rpcrt4 77EB8FE1).
===========================================================================*/
RPC_STATUS WINAPI ExRpcrt4_RpcServerUnregisterIfEx(RPC_IF_HANDLE IfSpec, void *MgrTypeUuid,
                                                   int RundownContextHandles)
{
    RPC_STATUS status;
    BYTE heldMarker;                                 /* its address marks the handles held meanwhile */

    LocateRuntime();
    if (g_runtime.PerformRpcInitialization == NULL || g_runtime.RpcServerUnregisterIf == NULL)
        return ERROR_PROC_NOT_FOUND_;                /* not Windows 2000's rpcrt4 at all */
    status = g_runtime.PerformRpcInitialization();   /* answers at once once the runtime runs */
    if (status != RPC_S_OK) return status;
    if (IfSpec == NULL) return ERROR_INVALID_PARAMETER_;

    status = g_runtime.RpcServerUnregisterIf(IfSpec, MgrTypeUuid, TRUE);
    if (status != RPC_S_OK) return status;

    if (g_runtime.WalkPossible)
        DestroyContextHandlesOnEveryAddress((const BYTE *)IfSpec + RPC_SERVER_INTERFACE_INTERFACE_ID,
                                            RundownContextHandles != 0, &heldMarker);
    return RPC_S_OK;
}
