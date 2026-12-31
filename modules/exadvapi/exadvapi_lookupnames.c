/*===========================================================================
  exadvapi_lookupnames.c -- Windows XP's LsaLookupNames2 on Windows 2000.

  WHAT A PROGRAM ASKS
      NTSTATUS LsaLookupNames2(LSA_HANDLE PolicyHandle, ULONG Flags,
                               ULONG Count, PLSA_UNICODE_STRING Names,
                               PLSA_REFERENCED_DOMAIN_LIST *ReferencedDomains,
                               PLSA_TRANSLATED_SID2 *Sids);
    The SIDs of accounts by their names. LsaLookupNames gives the last number
    of each SID and leaves it to the program to put it behind the domain's; this
    gives whole SIDs, and with them those that are no domain's. Flags:
    LSA_LOOKUP_ISOLATED_AS_LOCAL (80000000h), a name without a domain is one of
    the computer's own.

    The .NET Framework turns names into SIDs with it (NTAccount.Translate) on
    every Windows whose version is above 5.0. When a setup that was given
    Windows XP runs a .NET program (ServiceModelReg.exe of the .NET Framework
    3.0), the program sees Windows XP, too, and stopped: "Unable to find an
    entry point named 'LsaLookupNames2'".

  WINDOWS XP'S CODE (advapi32 5.1.2600.5512, LsaLookupNames2 77DE5CCE and
  LsaICLookupNames 77DE5D18, with Microsoft's symbols)
    1. Sids and ReferencedDomains must be there (STATUS_INVALID_PARAMETER), and
       get NULL; more than 5000h names are STATUS_TOO_MANY_NAMES.
    2. The server of the policy handle is asked with LsarLookupNames3, procedure
       68 of the LSA's interface, which answers whole SIDs.
    3. A server that does not know the procedure (RPC_NT_PROCNUM_OUT_OF_RANGE,
       RPC_NT_UNKNOWN_IF) is asked with LsarLookupNames2, procedure 58, or
       with LsarLookupNames, 14, and the client puts the SIDs together: the
       domain's with the relative identifier behind it; the domain's alone for
       the identifier -1 (the name is a domain's); none for a deleted, an
       invalid or an unknown account. A domain that is not in the list, or whose
       SID has more than four numbers, is STATUS_INVALID_NETWORK_RESPONSE,
       as is an answer without entries to a call that succeeded; both lists
       are NULL then.

  WINDOWS 2000
    Its LSA is such an older server, and its advapi32 has step 3's calls:
    LsaICLookupNames asks LsarLookupNames2, then LsarLookupNames, and hands out
    what the server said, flags included. Its server does not look at the
    options (LsarLookupNames2 in lsasrv.dll 5.0.2195.7011). So for the
    computer's own accounts Windows XP's client would get the same answers from
    it as this one.
    Step 2 counts for a server on the network that is newer than Windows 2000.
    The request is marshalled here in NDR through the RPC runtime's message
    interface, the layer every MIDL-generated stub stands on, as in
    exadvapi_traceguids.c: one procedure is clearer written out than as
    interpreter format strings. When the call does not get through, whatever
    the reason, step 3 follows, and Windows 2000's client has the word about it.

    LocalService and NetworkService, which Windows 2000's LSA does not know,
    are filled in as in LsaLookupNames (exadvapi_sid.c).
===========================================================================*/
#include "excore.h"
#include "exadvapi_lsalookup.h"

__declspec(dllimport) HMODULE  WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) HMODULE  WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) FARPROC  WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) PVOID    WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) LONG     WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange, LONG comparand);
__declspec(dllimport) NTSTATUS WINAPI LsaFreeMemory(PVOID buffer);

#define ZEROED_MEMORY                       0x0040u   /* LMEM_FIXED | LMEM_ZEROINIT: what LsaFreeMemory releases */

#define STATUS_INVALID_PARAMETER_           ((NTSTATUS)0xC000000DL)
#define STATUS_TOO_MANY_NAMES_              ((NTSTATUS)0xC00000CDL)
#define STATUS_INVALID_NETWORK_RESPONSE_    ((NTSTATUS)0xC00000C3L)

#define MOST_NAMES                          0x5000u
#define RELATIVE_ID_OF_A_DOMAIN             0xFFFFFFFFu
#define NO_DOMAIN                           (-1)

#define SID_HEAD_BYTES                      8u        /* revision, count, authority */
#define SID_MOST_NUMBERS                    15u
#define SID_BYTES(numbers)                  (SID_HEAD_BYTES + 4u * (numbers))
#define DOMAIN_SID_MOST_NUMBERS             4u        /* of an older server's answer: one more has to fit */
#define ACCOUNT_SID_MOST_BYTES              SID_BYTES(DOMAIN_SID_MOST_NUMBERS + 1u)

typedef struct _LOOKUP_SID2 {                         /* LSA_TRANSLATED_SID2 */
    DWORD Use;                                        /* SID_NAME_USE */
    PSID  Sid;                                        /* NULL: none */
    LONG  DomainIndex;
    ULONG Flags;                                      /* how the name was found */
} LOOKUP_SID2;

typedef struct _LOOKUP_SID_EX {                       /* LSA_TRANSLATED_SID_EX: an older server's answer */
    DWORD Use;
    ULONG RelativeId;
    LONG  DomainIndex;
    ULONG Flags;
} LOOKUP_SID_EX;

/*---------------------------------------------------------------------------
  Procedure 68: the request.
---------------------------------------------------------------------------*/
#define CONTEXT_HANDLE_BYTES                20u       /* attributes and a UUID */
#define LOOKUP_LEVEL_WORKSTATION            1u        /* LsapLookupWksta: ask whoever may know the name */
#define CLIENT_REVISION_WINDOWS_2000        2u        /* the client knows LsarLookupNames2's error codes */
#define FIRST_REFERENT                      0x00020000u    /* any number but 0 says "a pointer, and what it points to follows" */

typedef struct _WIRE_WRITER {
    BYTE *Bytes;                                      /* NULL: count only */
    ULONG Position;
} WIRE_WRITER;

static void WriteShort(WIRE_WRITER *writer, ULONG value)
{
    if (writer->Bytes != NULL) {
        writer->Bytes[writer->Position]     = (BYTE)value;
        writer->Bytes[writer->Position + 1] = (BYTE)(value >> 8);
    }
    writer->Position += 2;
}

/* A ULONG, on a multiple of four. */
static void WriteLong(WIRE_WRITER *writer, ULONG value)
{
    if (writer->Position & 2) WriteShort(writer, 0);
    WriteShort(writer, value);
    WriteShort(writer, value >> 16);
}

/* Everything behind the policy handle. */
static void WriteRequest(WIRE_WRITER *writer, ULONG flags, ULONG count, const EX_LSA_UNICODE_STRING *names)
{
    ULONG index, character;

    WriteLong(writer, count);
    WriteLong(writer, count);                         /* Names: an array of `count`, */
    for (index = 0; index < count; index++) {
        WriteShort(writer, names[index].Length);
        WriteShort(writer, names[index].MaximumLength);
        WriteLong(writer, names[index].Buffer != NULL ? FIRST_REFERENT + 4 * index : 0);
    }
    for (index = 0; index < count; index++) {         /* and the texts */
        if (names[index].Buffer == NULL) continue;
        WriteLong(writer, names[index].MaximumLength / sizeof(WCHAR));      /* room, */
        WriteLong(writer, 0);                                               /* first, */
        WriteLong(writer, names[index].Length / sizeof(WCHAR));             /* and number of characters */
        for (character = 0; character < names[index].Length / sizeof(WCHAR); character++)
            WriteShort(writer, names[index].Buffer[character]);
    }
    WriteLong(writer, 0);                             /* TranslatedSids: none yet */
    WriteLong(writer, 0);
    WriteShort(writer, LOOKUP_LEVEL_WORKSTATION);     /* (an enumeration has two bytes) */
    WriteLong(writer, 0);                             /* MappedCount */
    WriteLong(writer, flags);
    WriteLong(writer, CLIENT_REVISION_WINDOWS_2000);
}

/* A name no stub would send. */
static BOOL IsNameMalformed(const EX_LSA_UNICODE_STRING *name)
{
    return name->Length > name->MaximumLength || (name->Length & 1) != 0 || (name->MaximumLength & 1) != 0 ||
           (name->Buffer == NULL && name->Length != 0);
}

/*---------------------------------------------------------------------------
  Procedure 68: the answer, read twice: first to see how much memory the two
  lists take, then into it.
---------------------------------------------------------------------------*/
typedef struct _WIRE_READER {
    const BYTE *Bytes;
    ULONG       Length;
    ULONG       Position;
} WIRE_READER;

typedef struct _LIST_BLOCK {
    BYTE *Memory;                                     /* NULL: count only */
    ULONG Used;
} LIST_BLOCK;

static BOOL HasBytes(const WIRE_READER *reader, ULONG bytes)
{
    return reader->Position <= reader->Length && bytes <= reader->Length - reader->Position;
}

static BOOL ReadShort(WIRE_READER *reader, ULONG *value)
{
    if (!HasBytes(reader, 2)) return FALSE;
    *value = reader->Bytes[reader->Position] | ((ULONG)reader->Bytes[reader->Position + 1] << 8);
    reader->Position += 2;
    return TRUE;
}

/* A ULONG, on a multiple of four. */
static BOOL ReadLong(WIRE_READER *reader, ULONG *value)
{
    ULONG low, high;
    reader->Position = (reader->Position + 3) & ~3u;
    if (!ReadShort(reader, &low) || !ReadShort(reader, &high)) return FALSE;
    *value = low | (high << 16);
    return TRUE;
}

/* The next `bytes` of a block, on a multiple of four; NULL while only counting. */
static BYTE *TakeRoom(LIST_BLOCK *block, ULONG bytes)
{
    BYTE *room;
    block->Used = (block->Used + 3) & ~3u;
    room = block->Memory != NULL ? block->Memory + block->Used : NULL;
    block->Used += bytes;
    return room;
}

static BOOL ReadSid(WIRE_READER *reader, LIST_BLOCK *block, PSID *sid)
{
    ULONG numbers, index;
    const BYTE *source;
    BYTE *room;

    if (!ReadLong(reader, &numbers) || numbers > SID_MOST_NUMBERS || !HasBytes(reader, SID_BYTES(numbers))) return FALSE;
    source = reader->Bytes + reader->Position;
    if (source[1] != numbers) return FALSE;
    room = TakeRoom(block, SID_BYTES(numbers));
    if (room != NULL) {
        for (index = 0; index < SID_BYTES(numbers); index++) room[index] = source[index];
        *sid = (PSID)room;
    }
    reader->Position += SID_BYTES(numbers);
    return TRUE;
}

/* A domain's name, with a terminator it does not count. */
static BOOL ReadName(WIRE_READER *reader, LIST_BLOCK *block, EX_LSA_UNICODE_STRING *name)
{
    ULONG room, first, characters, index, character;
    WCHAR *text;

    if (!ReadLong(reader, &room) || !ReadLong(reader, &first) || !ReadLong(reader, &characters) ||
        first != 0 || characters > room || characters > 0x7FFEu || !HasBytes(reader, characters * sizeof(WCHAR))) return FALSE;
    text = (WCHAR *)TakeRoom(block, (characters + 1) * sizeof(WCHAR));
    for (index = 0; index < characters; index++) {
        if (!ReadShort(reader, &character)) return FALSE;
        if (text != NULL) text[index] = (WCHAR)character;
    }
    if (text != NULL) {
        text[characters] = 0;
        name->Buffer        = text;
        name->Length        = (USHORT)(characters * sizeof(WCHAR));
        name->MaximumLength = (USHORT)((characters + 1) * sizeof(WCHAR));
    }
    return TRUE;
}

/* PLSAPR_REFERENCED_DOMAIN_LIST: { Entries, Domains, MaxEntries }, then each
   domain { Length, MaximumLength, name pointer, SID pointer }, then the names and
   SIDs. The block stays empty when there is no list. */
#define WIRE_DOMAIN_BYTES                   12u
static BOOL ReadDomainList(WIRE_READER *reader, LIST_BLOCK *block)
{
    ULONG list, entries, domains, mostEntries, elements, index, ignored, namePointer, sidPointer;
    EX_LSA_REFERENCED_DOMAIN_LIST *result;
    EX_LSA_TRUST_INFORMATION *domain, noDomain;
    WIRE_READER heads;

    if (!ReadLong(reader, &list)) return FALSE;
    if (list == 0) return TRUE;
    if (!ReadLong(reader, &entries) || !ReadLong(reader, &domains) || !ReadLong(reader, &mostEntries)) return FALSE;
    result = (EX_LSA_REFERENCED_DOMAIN_LIST *)TakeRoom(block, sizeof(*result));
    if (result != NULL) result->Entries = entries;
    if (domains == 0) return entries == 0;
    if (!ReadLong(reader, &elements) || elements != entries || entries > reader->Length / WIRE_DOMAIN_BYTES ||
        !HasBytes(reader, entries * WIRE_DOMAIN_BYTES)) return FALSE;
    domain = (EX_LSA_TRUST_INFORMATION *)TakeRoom(block, entries * sizeof(*domain));
    if (result != NULL) result->Domains = domain;

    heads = *reader;
    reader->Position += entries * WIRE_DOMAIN_BYTES;
    for (index = 0; index < entries; index++) {
        EX_LSA_TRUST_INFORMATION *target = domain != NULL ? &domain[index] : &noDomain;
        if (!ReadShort(&heads, &ignored) || !ReadShort(&heads, &ignored) ||        /* the text has its own lengths */
            !ReadLong(&heads, &namePointer) || !ReadLong(&heads, &sidPointer)) return FALSE;
        if (namePointer != 0 && !ReadName(reader, block, &target->Name)) return FALSE;
        if (sidPointer  != 0 && !ReadSid(reader, block, &target->Sid)) return FALSE;
    }
    return TRUE;
}

/* LSAPR_TRANSLATED_SIDS_EX2: { Entries, Sids }, then each account { Use, SID
   pointer, DomainIndex, Flags }, then the SIDs. */
#define WIRE_ACCOUNT_BYTES                  16u
static BOOL ReadAccounts(WIRE_READER *reader, ULONG count, LIST_BLOCK *block)
{
    ULONG entries, accounts, elements, index, use, sidPointer, domainIndex, flags;
    LOOKUP_SID2 *account, noAccount;
    WIRE_READER heads;

    if (!ReadLong(reader, &entries) || !ReadLong(reader, &accounts)) return FALSE;
    if (accounts == 0) return TRUE;
    if (!ReadLong(reader, &elements) || elements != entries || entries != count || entries > reader->Length / WIRE_ACCOUNT_BYTES ||
        !HasBytes(reader, entries * WIRE_ACCOUNT_BYTES)) return FALSE;
    account = (LOOKUP_SID2 *)TakeRoom(block, entries * sizeof(*account));

    heads = *reader;
    reader->Position += entries * WIRE_ACCOUNT_BYTES;
    for (index = 0; index < entries; index++) {
        LOOKUP_SID2 *target = account != NULL ? &account[index] : &noAccount;
        if (!ReadShort(&heads, &use) || !ReadLong(&heads, &sidPointer) || !ReadLong(&heads, &domainIndex) || !ReadLong(&heads, &flags))
            return FALSE;
        target->Use         = use;
        target->DomainIndex = (LONG)domainIndex;
        target->Flags       = flags;
        if (sidPointer != 0 && !ReadSid(reader, block, &target->Sid)) return FALSE;
    }
    return TRUE;
}

static BOOL ReadAnswer(const BYTE *bytes, ULONG length, ULONG count, LIST_BLOCK *domains, LIST_BLOCK *accounts, NTSTATUS *status)
{
    WIRE_READER reader;
    ULONG mappedCount, returned;

    reader.Bytes    = bytes;
    reader.Length   = length;
    reader.Position = 0;
    if (!ReadDomainList(&reader, domains) || !ReadAccounts(&reader, count, accounts) || !ReadLong(&reader, &mappedCount) ||
        !ReadLong(&reader, &returned)) return FALSE;
    *status = (NTSTATUS)returned;
    return TRUE;
}

/*---------------------------------------------------------------------------
  Procedure 68: the call.
---------------------------------------------------------------------------*/
typedef struct _RPC_UUID { ULONG Data1; USHORT Data2, Data3; BYTE Data4[8]; } RPC_UUID;
typedef struct _RPC_SYNTAX { RPC_UUID Uuid; USHORT Major, Minor; } RPC_SYNTAX;                   /* RPC_SYNTAX_IDENTIFIER */
typedef struct _RPC_INTERFACE {                                                                  /* RPC_CLIENT_INTERFACE */
    UINT        Length;
    RPC_SYNTAX  Interface, TransferSyntax;
    PVOID       DispatchTable;
    UINT        EndpointCount;
    PVOID       Endpoint;
    ULONG_PTR   Reserved;
    const void *InterpreterInformation;
    UINT        Flags;
} RPC_INTERFACE;
typedef struct _RPC_MESSAGE_ {                                                                   /* RPC_MESSAGE */
    PVOID Binding;
    ULONG DataRepresentation;
    PVOID Buffer;
    UINT  BufferLength;
    UINT  ProcedureNumber;
    PVOID TransferSyntax, Interface, ReservedForRuntime, ManagerEntryPoints, ImportContext;
    ULONG Flags;
} RPC_MESSAGE_;

/* The LSA's interface, 12345778-1234-abcd-ef00-0123456789ab version 0.0, in NDR 2.0. */
static const RPC_INTERFACE kLsaInterface = {
    sizeof(RPC_INTERFACE),
    { { 0x12345778, 0x1234, 0xabcd, { 0xef, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab } }, 0, 0 },
    { { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, 2, 0 },
    NULL, 0, NULL, 0, NULL, 0
};
#define PROCEDURE_LOOKUP_NAMES_3            68u
#define PROCEDURE_FLAGS_VALID               0x8000u
#define LITTLE_ENDIAN_AND_ASCII             0x10u     /* the low byte of the data representation */

typedef PVOID (WINAPI *PFN_NDRCContextBinding)(PVOID context);
typedef void  (WINAPI *PFN_NDRCContextMarshall)(PVOID context, PVOID buffer);
typedef LONG  (WINAPI *PFN_I_RpcMessage)(RPC_MESSAGE_ *message);
typedef struct _RPC_ROUTINES {
    PFN_NDRCContextBinding  ContextBinding;           /* a context handle's server, */
    PFN_NDRCContextMarshall ContextMarshall;          /* and the handle as it is sent */
    PFN_I_RpcMessage        GetBuffer, SendReceive, FreeBuffer;
} RPC_ROUTINES;

/* The routines of rpcrt4.dll, which is in every process that has advapi32.dll. */
static const RPC_ROUTINES *RpcRoutines(void)
{
    static RPC_ROUTINES  routines;
    static LONG volatile areThere;                    /* 0 not looked up yet, 1 there, -1 not */
    RPC_ROUTINES found;
    HMODULE rpcrt4;

    if (areThere == 0) {
        rpcrt4 = LoadLibraryW(L"rpcrt4.dll");
        found.ContextBinding  = rpcrt4 == NULL ? NULL : (PFN_NDRCContextBinding)GetProcAddress(rpcrt4, "NDRCContextBinding");
        found.ContextMarshall = rpcrt4 == NULL ? NULL : (PFN_NDRCContextMarshall)GetProcAddress(rpcrt4, "NDRCContextMarshall");
        found.GetBuffer       = rpcrt4 == NULL ? NULL : (PFN_I_RpcMessage)GetProcAddress(rpcrt4, "I_RpcGetBuffer");
        found.SendReceive     = rpcrt4 == NULL ? NULL : (PFN_I_RpcMessage)GetProcAddress(rpcrt4, "I_RpcSendReceive");
        found.FreeBuffer      = rpcrt4 == NULL ? NULL : (PFN_I_RpcMessage)GetProcAddress(rpcrt4, "I_RpcFreeBuffer");
        if (found.ContextBinding != NULL && found.ContextMarshall != NULL && found.GetBuffer != NULL &&
            found.SendReceive != NULL && found.FreeBuffer != NULL) {
            routines = found;                         /* the same whichever thread comes first */
            InterlockedCompareExchange(&areThere, 1, 0);
        } else {
            InterlockedCompareExchange(&areThere, -1, 0);
        }
    }
    return areThere > 0 ? &routines : NULL;
}

typedef struct _LOOKUP_CALL {
    EX_LSA_HANDLE                  Policy;
    ULONG                          Flags, Count;
    const EX_LSA_UNICODE_STRING   *Names;
    EX_LSA_REFERENCED_DOMAIN_LIST *Domains;           /* the answer */
    LOOKUP_SID2                   *Accounts;
    NTSTATUS                       Status;
    BOOL                           IsAnswered;        /* by a server that knows the procedure */
} LOOKUP_CALL;

/* The runtime raises an exception for a handle that is none. */
static void AskWithProcedure68(void *argument)
{
    LOOKUP_CALL        *call = (LOOKUP_CALL *)argument;
    const RPC_ROUTINES *rpc = RpcRoutines();
    static const RPC_MESSAGE_ emptyMessage;
    RPC_MESSAGE_ message = emptyMessage;
    WIRE_WRITER  writer;
    LIST_BLOCK   domains = { NULL, 0 }, accounts = { NULL, 0 };
    ULONG        index;

    if (rpc == NULL || call->Policy == NULL || (call->Count != 0 && call->Names == NULL)) return;
    for (index = 0; index < call->Count; index++) if (IsNameMalformed(&call->Names[index])) return;

    writer.Bytes    = NULL;
    writer.Position = CONTEXT_HANDLE_BYTES;
    WriteRequest(&writer, call->Flags, call->Count, call->Names);
    message.Binding         = rpc->ContextBinding(call->Policy);
    message.Interface       = (PVOID)&kLsaInterface;
    message.ProcedureNumber = PROCEDURE_LOOKUP_NAMES_3 | PROCEDURE_FLAGS_VALID;
    message.BufferLength    = writer.Position;
    if (rpc->GetBuffer(&message) != 0) return;
    rpc->ContextMarshall(call->Policy, message.Buffer);
    writer.Bytes    = (BYTE *)message.Buffer;
    writer.Position = CONTEXT_HANDLE_BYTES;
    WriteRequest(&writer, call->Flags, call->Count, call->Names);
    if (rpc->SendReceive(&message) != 0) return;                            /* (the runtime has freed the buffer) */

    if ((message.DataRepresentation & 0xFFu) == LITTLE_ENDIAN_AND_ASCII &&
        ReadAnswer((const BYTE *)message.Buffer, message.BufferLength, call->Count, &domains, &accounts, &call->Status)) {
        call->IsAnswered = TRUE;
        if (domains.Used != 0)  domains.Memory  = (BYTE *)LocalAlloc(ZEROED_MEMORY, domains.Used);
        if (accounts.Used != 0) accounts.Memory = (BYTE *)LocalAlloc(ZEROED_MEMORY, accounts.Used);
        if ((domains.Used != 0 && domains.Memory == NULL) || (accounts.Used != 0 && accounts.Memory == NULL)) {
            if (domains.Memory != NULL)  LsaFreeMemory(domains.Memory);
            if (accounts.Memory != NULL) LsaFreeMemory(accounts.Memory);
            domains.Memory = accounts.Memory = NULL;
            call->Status = EX_STATUS_NO_MEMORY;
        } else {
            domains.Used = accounts.Used = 0;
            ReadAnswer((const BYTE *)message.Buffer, message.BufferLength, call->Count, &domains, &accounts, &call->Status);
        }
        call->Domains  = (EX_LSA_REFERENCED_DOMAIN_LIST *)domains.Memory;
        call->Accounts = (LOOKUP_SID2 *)accounts.Memory;
    }
    rpc->FreeBuffer(&message);
}

/*---------------------------------------------------------------------------
  An older server's answer: whole SIDs from domains and relative identifiers.
---------------------------------------------------------------------------*/
static BOOL UseHasNoSid(DWORD use)
{
    return use == EX_SidTypeDeletedAccount || use == EX_SidTypeInvalid || use == EX_SidTypeUnknown;
}

/* `target` = the domain's SID, and the relative identifier behind it. */
static BOOL ComposeAccountSid(const EX_LSA_REFERENCED_DOMAIN_LIST *domains, LONG domainIndex, ULONG relativeId,
                              BYTE target[ACCOUNT_SID_MOST_BYTES])
{
    const BYTE *domainSid;
    ULONG numbers, index;

    if (domainIndex == NO_DOMAIN || domains == NULL || (ULONG)domainIndex >= domains->Entries) return FALSE;
    domainSid = (const BYTE *)domains->Domains[domainIndex].Sid;
    if (domainSid == NULL || domainSid[1] > DOMAIN_SID_MOST_NUMBERS) return FALSE;
    numbers = domainSid[1];
    for (index = 0; index < SID_BYTES(numbers); index++) target[index] = domainSid[index];
    if (relativeId != RELATIVE_ID_OF_A_DOMAIN) {
        *(ULONG *)(target + SID_BYTES(numbers)) = relativeId;
        target[1] = (BYTE)(numbers + 1);
    }
    return TRUE;
}

/* One block: the entries, and behind them room for a SID each. */
static LOOKUP_SID2 *AllocateAccounts(ULONG count)
{
    return (LOOKUP_SID2 *)LocalAlloc(ZEROED_MEMORY, count * (sizeof(LOOKUP_SID2) + ACCOUNT_SID_MOST_BYTES));
}

static BYTE *RoomForSid(LOOKUP_SID2 *accounts, ULONG count, ULONG index)
{
    return (BYTE *)(accounts + count) + index * ACCOUNT_SID_MOST_BYTES;
}

static NTSTATUS ComposeAccounts(ULONG count, const LOOKUP_SID_EX *answer, const EX_LSA_REFERENCED_DOMAIN_LIST *domains,
                                LOOKUP_SID2 *accounts)
{
    ULONG index;
    for (index = 0; index < count; index++) {
        accounts[index].Use         = answer[index].Use;
        accounts[index].DomainIndex = answer[index].DomainIndex;
        accounts[index].Flags       = answer[index].Flags;
        if (UseHasNoSid(answer[index].Use)) continue;
        accounts[index].Sid = (PSID)RoomForSid(accounts, count, index);
        if (!ComposeAccountSid(domains, answer[index].DomainIndex, answer[index].RelativeId, (BYTE *)accounts[index].Sid))
            return STATUS_INVALID_NETWORK_RESPONSE_;
    }
    return EX_STATUS_SUCCESS;
}

/* LocalService and NetworkService in an answer that does not know them.
   *domains can become another list. */
static NTSTATUS FillInServiceAccounts(ULONG count, const EX_LSA_UNICODE_STRING *names, EX_LSA_REFERENCED_DOMAIN_LIST **domains,
                                      LOOKUP_SID2 *accounts)
{
    EX_LSA_REFERENCED_DOMAIN_LIST *merged;
    LONG  ntAuthority = NO_DOMAIN;
    ULONG index, relativeId, mapped = 0;

    merged = ExMergeNtAuthorityDomain(*domains, &ntAuthority);
    if (merged == NULL) return EX_STATUS_NO_MEMORY;
    if (merged != *domains && *domains != NULL) LsaFreeMemory(*domains);
    *domains = merged;
    for (index = 0; index < count; index++) {
        relativeId = ExLsaNameKind(&names[index]);
        if (relativeId != 0) {
            accounts[index].Use         = EX_SidTypeWellKnownGroup;
            accounts[index].DomainIndex = ntAuthority;
            accounts[index].Flags       = 0;
            accounts[index].Sid         = (PSID)RoomForSid(accounts, count, index);
            if (!ComposeAccountSid(merged, ntAuthority, relativeId, (BYTE *)accounts[index].Sid)) return STATUS_INVALID_NETWORK_RESPONSE_;
        }
        if (ExUseIsMapped(accounts[index].Use)) mapped++;
    }
    return mapped == count ? EX_STATUS_SUCCESS : EX_STATUS_SOME_NOT_MAPPED;
}

typedef NTSTATUS (WINAPI *PFN_LsaICLookupNames)(EX_LSA_HANDLE policy, ULONG count, const EX_LSA_UNICODE_STRING *names,
                                                EX_LSA_REFERENCED_DOMAIN_LIST **domains, LOOKUP_SID_EX **accounts,
                                                ULONG lookupLevel, ULONG *mappedCount, ULONG *serverRevision);

static NTSTATUS AskOlderServer(EX_LSA_HANDLE policy, ULONG count, const EX_LSA_UNICODE_STRING *names,
                               EX_LSA_REFERENCED_DOMAIN_LIST **domains, LOOKUP_SID2 **accounts)
{
    static PFN_LsaICLookupNames lookupNames;          /* Windows 2000's own (the same whichever thread looks it up) */
    LOOKUP_SID_EX *answer = NULL;
    ULONG    index, serviceNames = 0, mappedCount = 0;
    NTSTATUS status, problem = EX_STATUS_SUCCESS;

    if (lookupNames == NULL)
        lookupNames = (PFN_LsaICLookupNames)GetProcAddress(GetModuleHandleW(L"advapi32.dll"), "LsaICLookupNames");
    if (lookupNames == NULL) return EX_STATUS_PROCEDURE_NOT_FOUND;

    status = lookupNames(policy, count, names, domains, &answer, LOOKUP_LEVEL_WORKSTATION, &mappedCount, NULL);
    if (names != NULL && (status >= 0 || status == EX_STATUS_NONE_MAPPED))
        for (index = 0; index < count; index++) if (ExLsaNameKind(&names[index]) != 0) serviceNames++;
    if (answer == NULL && serviceNames == 0) return status;

    *accounts = AllocateAccounts(count);
    if (*accounts == NULL) {
        problem = EX_STATUS_NO_MEMORY;
    } else if (answer != NULL) {
        problem = ComposeAccounts(count, answer, *domains, *accounts);
    } else {
        for (index = 0; index < count; index++) {
            (*accounts)[index].Use         = EX_SidTypeUnknown;
            (*accounts)[index].DomainIndex = NO_DOMAIN;
        }
    }
    if (answer != NULL) LsaFreeMemory(answer);
    if (problem == EX_STATUS_SUCCESS && serviceNames != 0)
        problem = status = FillInServiceAccounts(count, names, domains, *accounts);
    return problem < 0 ? problem : status;
}

/*---------------------------------------------------------------------------
  LsaLookupNames2.
---------------------------------------------------------------------------*/
NTSTATUS WINAPI ExAdvapiLsaLookupNames2(EX_LSA_HANDLE policy, ULONG flags, ULONG count, EX_LSA_UNICODE_STRING *names,
                                        EX_LSA_REFERENCED_DOMAIN_LIST **referencedDomains, LOOKUP_SID2 **sids)
{
    static const LOOKUP_CALL noCall;
    LOOKUP_CALL call = noCall;

    if (sids == NULL || referencedDomains == NULL) return STATUS_INVALID_PARAMETER_;
    *referencedDomains = NULL;
    *sids = NULL;
    if (count > MOST_NAMES) return STATUS_TOO_MANY_NAMES_;

    call.Policy = policy;
    call.Flags  = flags;
    call.Count  = count;
    call.Names  = names;
    ExCoreGuardedCall(AskWithProcedure68, &call);
    if (!call.IsAnswered) call.Status = AskOlderServer(policy, count, names, &call.Domains, &call.Accounts);

    if (call.Status >= 0 && count != 0 && call.Accounts == NULL) call.Status = STATUS_INVALID_NETWORK_RESPONSE_;
    if (call.Status == STATUS_INVALID_NETWORK_RESPONSE_ || call.Status == EX_STATUS_NO_MEMORY) {
        if (call.Domains != NULL)  LsaFreeMemory(call.Domains);
        if (call.Accounts != NULL) LsaFreeMemory(call.Accounts);
        return call.Status;
    }
    *referencedDomains = call.Domains;
    *sids = call.Accounts;
    return call.Status;
}
