/*===========================================================================
  exadvapi_lookupnames_hostdriver.c -- host-side driver for LsaLookupNames2
  (modules/exadvapi/exadvapi_lookupnames.c), used by
  exadvapi_lookupnames_hosttest.py.

  The RPC runtime, Windows 2000's LsaICLookupNames and the service accounts of
  exadvapi_sid.c stand below as functions that answer what the script says and
  keep what they were asked. One command per line, one answer line each;
  numbers are hexadecimal, bytes and UTF-16LE texts hex, "-" is empty:

    names TEXT ...                    the names of the next lookups; TEXT is
                                      "hex" or "null" (a NULL buffer)
    malformed INDEX LENGTH MAXIMUM    another Length and MaximumLength for one
    newer RPCSTATUS REPLY [DATAREP]   what I_RpcSendReceive returns, and the
                                      answer of procedure 68
    older STATUS DOMAINS ACCOUNTS     what LsaICLookupNames answers: DOMAINS is
                                      "none" or "NAME:SID,..." (SID may be "-"),
                                      ACCOUNTS "none" or "USE:RID:INDEX:FLAGS,..."
    memory N                          the Nth allocation from now on fails
    lookup FLAGS COUNT                -> "STATUS DOMAINS SIDS REQUEST", SIDS
                                      "none" or "USE:SID:INDEX:FLAGS,..."
    arguments                         -> the checks of the arguments

  Built with gcc -m32 (the i386 data model the module is written for) under
  AddressSanitizer + UndefinedBehaviorSanitizer; every block of an answer is
  released with one LsaFreeMemory, and nothing else may be left.
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "exadvapi_lookupnames.c"

#define LINE_CAPACITY 400000
#define MANY          64
static int g_blocks, g_failingAllocation;

static int Digits(const char *hex, BYTE *bytes)
{
    int length = strcmp(hex, "-") == 0 ? 0 : (int)strlen(hex) / 2, i;
    unsigned value;
    for (i = 0; i < length; i++) { sscanf(hex + 2 * i, "%2x", &value); bytes[i] = (BYTE)value; }
    return length;
}

/*------------------------------------------------------------------- Windows */
PVOID WINAPI LocalAlloc(UINT flags, SIZE_T bytes)
{
    if (flags != 0x40) abort();
    if (g_failingAllocation != 0 && --g_failingAllocation == 0) return NULL;
    g_blocks++;
    return calloc(1, bytes);
}
NTSTATUS WINAPI LsaFreeMemory(PVOID block) { g_blocks--; free(block); return 0; }
LONG WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange, LONG comparand)
{
    LONG before = *target;
    if (before == comparand) *target = exchange;
    return before;
}
ULONG WINAPI ExCoreGuardedCall(EXCORE_GUARDED_ROUTINE routine, void *argument) { routine(argument); return 0; }

/*--------------------------------------------- the service accounts (exadvapi_sid.c) */
static BOOL IsName(const EX_LSA_UNICODE_STRING *name, const char *text)
{
    ULONG i;
    if (name->Buffer == NULL || name->Length != 2 * strlen(text)) return FALSE;
    for (i = 0; text[i] != 0; i++) if (name->Buffer[i] != (WCHAR)text[i]) return FALSE;
    return TRUE;
}
ULONG ExLsaNameKind(const EX_LSA_UNICODE_STRING *name) { return IsName(name, "LocalService") ? 19 : IsName(name, "NetworkService") ? 20 : 0; }

static const BYTE kNtAuthority[8] = { 1, 0, 0, 0, 0, 0, 0, 5 };
EX_LSA_REFERENCED_DOMAIN_LIST *ExMergeNtAuthorityDomain(EX_LSA_REFERENCED_DOMAIN_LIST *genuine, LONG *ntAuthorityIndex)
{
    ULONG existing = genuine != NULL ? genuine->Entries : 0, i;
    EX_LSA_REFERENCED_DOMAIN_LIST *merged;
    for (i = 0; i < existing; i++)
        if (genuine->Domains[i].Sid != NULL && memcmp(genuine->Domains[i].Sid, kNtAuthority, 8) == 0) { *ntAuthorityIndex = (LONG)i; return genuine; }
    /* (The real one copies names and SIDs, too; here they may point into what
       the driver keeps.) */
    merged = (EX_LSA_REFERENCED_DOMAIN_LIST *)LocalAlloc(0x40, sizeof(*merged) + (existing + 1) * sizeof(EX_LSA_TRUST_INFORMATION));
    if (merged == NULL) return NULL;
    merged->Entries = existing + 1;
    merged->Domains = (EX_LSA_TRUST_INFORMATION *)(merged + 1);
    for (i = 0; i < existing; i++) merged->Domains[i] = genuine->Domains[i];
    merged->Domains[existing].Sid = (PSID)kNtAuthority;
    *ntAuthorityIndex = (LONG)existing;
    return merged;
}

/*------------------------------------------------------ an older server's answer */
static NTSTATUS g_olderStatus;
static int      g_olderDomains, g_olderAccounts, g_timesOlder;       /* -1: no list */
static EX_LSA_TRUST_INFORMATION g_domain[MANY];
static LOOKUP_SID_EX            g_account[MANY];

static NTSTATUS WINAPI IcLookupNames(EX_LSA_HANDLE policy, ULONG count, const EX_LSA_UNICODE_STRING *names,
                                     EX_LSA_REFERENCED_DOMAIN_LIST **domains, LOOKUP_SID_EX **accounts,
                                     ULONG lookupLevel, ULONG *mappedCount, ULONG *serverRevision)
{
    (void)count; (void)names;
    if (policy != (EX_LSA_HANDLE)0x1234 || lookupLevel != 1 || mappedCount == NULL || serverRevision != NULL) abort();
    g_timesOlder++;
    *domains = NULL;
    *accounts = NULL;
    if (g_olderDomains >= 0) {
        *domains = (EX_LSA_REFERENCED_DOMAIN_LIST *)LocalAlloc(0x40, sizeof(**domains));
        if (*domains == NULL) return EX_STATUS_NO_MEMORY;
        (*domains)->Entries = g_olderDomains;
        (*domains)->Domains = g_domain;
    }
    if (g_olderAccounts >= 0) {
        *accounts = (LOOKUP_SID_EX *)LocalAlloc(0x40, g_olderAccounts * sizeof(**accounts));
        if (*accounts == NULL) return EX_STATUS_NO_MEMORY;
        memcpy(*accounts, g_account, g_olderAccounts * sizeof(**accounts));
    }
    return g_olderStatus;
}

/*---------------------------------------------------------------- the RPC runtime */
static LONG  g_newerStatus;
static ULONG g_dataRepresentation = 0x10;
static BYTE *g_reply, *g_request;
static UINT  g_replyBytes, g_requestBytes;
static int   g_buffers;

static PVOID WINAPI ContextBinding(PVOID context) { return context == (PVOID)0x1234 ? (PVOID)0x5678 : NULL; }
static void  WINAPI ContextMarshall(PVOID context, PVOID buffer) { (void)context; memset(buffer, 0xC5, 20); }
static LONG  WINAPI GetBuffer(RPC_MESSAGE_ *message)
{
    if (message->Binding != (PVOID)0x5678 || message->ProcedureNumber != (68 | 0x8000) || message->Interface != &kLsaInterface) abort();
    message->Buffer = malloc(message->BufferLength);
    g_buffers++;
    return 0;
}
static LONG WINAPI SendReceive(RPC_MESSAGE_ *message)
{
    free(g_request);
    g_requestBytes = message->BufferLength;
    g_request = message->Buffer;
    message->Buffer = NULL;
    if (g_newerStatus != 0) { g_buffers--; return g_newerStatus; }
    message->Buffer = malloc(g_replyBytes);
    memcpy(message->Buffer, g_reply, g_replyBytes);
    message->BufferLength = g_replyBytes;
    message->DataRepresentation = g_dataRepresentation;
    return 0;
}
static LONG WINAPI FreeBuffer(RPC_MESSAGE_ *message) { free(message->Buffer); g_buffers--; return 0; }

HMODULE WINAPI GetModuleHandleW(LPCWSTR name) { (void)name; return (HMODULE)1; }
HMODULE WINAPI LoadLibraryW(LPCWSTR name) { (void)name; return (HMODULE)2; }
FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name)
{
    static const struct { ULONG_PTR module; const char *name; void *function; } functions[] = {
        { 1, "LsaICLookupNames", IcLookupNames }, { 2, "NDRCContextBinding", ContextBinding }, { 2, "NDRCContextMarshall", ContextMarshall },
        { 2, "I_RpcGetBuffer", GetBuffer }, { 2, "I_RpcSendReceive", SendReceive }, { 2, "I_RpcFreeBuffer", FreeBuffer } };
    size_t i;
    for (i = 0; i < sizeof(functions) / sizeof(functions[0]); i++)
        if ((HMODULE)functions[i].module == module && strcmp(functions[i].name, name) == 0) return (FARPROC)functions[i].function;
    return NULL;
}

/*------------------------------------------------------------------ the commands */
static void PrintBytes(const BYTE *bytes, ULONG count)
{
    ULONG i;
    if (count == 0) printf("-");
    for (i = 0; i < count; i++) printf("%02x", bytes[i]);
}

int main(void)
{
    static char line[LINE_CAPACITY];
    static EX_LSA_UNICODE_STRING names[MANY];
    static BYTE domainSids[MANY][80];
    int count = 0, i;

    setvbuf(stdout, NULL, _IOLBF, 0);
    while (fgets(line, sizeof(line), stdin) != NULL) {
        char *command = strtok(line, " \r\n"), *token;
        if (command == NULL) { printf("ERR\n"); continue; }
        if (strcmp(command, "names") == 0) {
            for (i = 0; i < count; i++) free(names[i].Buffer);
            for (count = 0; count < MANY && (token = strtok(NULL, " \r\n")) != NULL; count++) {
                memset(&names[count], 0, sizeof(names[count]));
                if (strcmp(token, "null") == 0) continue;
                names[count].Buffer = malloc(strlen(token) / 2 + 1);          /* exactly: no terminator */
                names[count].Length = names[count].MaximumLength = (USHORT)Digits(token, (BYTE *)names[count].Buffer);
            }
            printf("OK\n");
        } else if (strcmp(command, "malformed") == 0) {
            i = atoi(strtok(NULL, " \r\n"));
            names[i].Length = (USHORT)atoi(strtok(NULL, " \r\n"));
            names[i].MaximumLength = (USHORT)atoi(strtok(NULL, " \r\n"));
            printf("OK\n");
        } else if (strcmp(command, "newer") == 0) {
            g_newerStatus = (LONG)strtoul(strtok(NULL, " \r\n"), NULL, 16);
            token = strtok(NULL, " \r\n");
            free(g_reply);
            g_reply = malloc(strlen(token) + 1);
            g_replyBytes = Digits(token, g_reply);
            token = strtok(NULL, " \r\n");
            g_dataRepresentation = token != NULL ? strtoul(token, NULL, 16) : 0x10;
            printf("OK\n");
        } else if (strcmp(command, "older") == 0) {
            char *domains, *accounts, *part, *rest;
            g_olderStatus = (NTSTATUS)strtoul(strtok(NULL, " \r\n"), NULL, 16);
            domains = strtok(NULL, " \r\n");
            accounts = strtok(NULL, " \r\n");
            g_olderDomains = g_olderAccounts = -1;
            if (strcmp(domains, "none") != 0)
                for (g_olderDomains = 0, part = strtok_r(domains, ",", &rest); part != NULL; part = strtok_r(NULL, ",", &rest)) {
                    char *sid = strchr(part, ':') + 1;
                    Digits(sid, domainSids[g_olderDomains]);
                    g_domain[g_olderDomains].Sid = strcmp(sid, "-") == 0 ? NULL : domainSids[g_olderDomains];
                    g_olderDomains++;
                }
            if (strcmp(accounts, "none") != 0)
                for (g_olderAccounts = 0, part = strtok_r(accounts, ",", &rest); part != NULL; part = strtok_r(NULL, ",", &rest)) {
                    unsigned use, rid, index, flags;
                    sscanf(part, "%x:%x:%x:%x", &use, &rid, &index, &flags);
                    g_account[g_olderAccounts].Use = use;
                    g_account[g_olderAccounts].RelativeId = rid;
                    g_account[g_olderAccounts].DomainIndex = (LONG)index;
                    g_account[g_olderAccounts++].Flags = flags;
                }
            printf("OK\n");
        } else if (strcmp(command, "memory") == 0) {
            g_failingAllocation = atoi(strtok(NULL, " \r\n"));
            printf("OK\n");
        } else if (strcmp(command, "lookup") == 0) {
            ULONG flags = strtoul(strtok(NULL, " \r\n"), NULL, 16), asked = strtoul(strtok(NULL, " \r\n"), NULL, 16), k;
            EX_LSA_REFERENCED_DOMAIN_LIST *domains = (EX_LSA_REFERENCED_DOMAIN_LIST *)1;
            LOOKUP_SID2 *sids = (LOOKUP_SID2 *)1;
            NTSTATUS status;
            EX_LSA_UNICODE_STRING *exact = malloc(count * sizeof(*exact) + 1);
            memcpy(exact, names, count * sizeof(*exact));
            g_requestBytes = 0;
            g_timesOlder = 0;
            status = ExAdvapiLsaLookupNames2((EX_LSA_HANDLE)0x1234, flags, asked, exact, &domains, &sids);
            free(exact);
            g_failingAllocation = 0;
            printf("%08x ", (unsigned)status);
            if (domains == NULL) printf("none");
            else {
                printf("%u", (unsigned)domains->Entries);
                for (k = 0; k < domains->Entries; k++) {
                    printf("|");
                    PrintBytes((const BYTE *)domains->Domains[k].Name.Buffer, domains->Domains[k].Name.Length);
                    printf(":");
                    PrintBytes((const BYTE *)domains->Domains[k].Sid, domains->Domains[k].Sid == NULL ? 0 : 8 + 4 * ((BYTE *)domains->Domains[k].Sid)[1]);
                    if (domains->Domains[k].Name.Buffer != NULL && domains->Domains[k].Name.Buffer[domains->Domains[k].Name.Length / 2] != 0) printf("!");
                }
            }
            printf(" ");
            if (sids == NULL) printf("none");
            else for (k = 0; k < asked; k++) {
                printf("%s%x:", k ? "|" : "", (unsigned)sids[k].Use);
                PrintBytes((const BYTE *)sids[k].Sid, sids[k].Sid == NULL ? 0 : 8 + 4 * ((BYTE *)sids[k].Sid)[1]);
                printf(":%x:%x", (unsigned)sids[k].DomainIndex, (unsigned)sids[k].Flags);
            }
            printf(" ");
            PrintBytes(g_request, g_requestBytes);
            if (domains != NULL) LsaFreeMemory(domains);
            if (sids != NULL) LsaFreeMemory(sids);
            printf(" %d%s\n", g_timesOlder, g_blocks != 0 ? " LEAK" : g_buffers != 0 ? " BUFFER" : "");
        } else if (strcmp(command, "arguments") == 0) {
            EX_LSA_REFERENCED_DOMAIN_LIST *domains = (EX_LSA_REFERENCED_DOMAIN_LIST *)1;
            LOOKUP_SID2 *sids = (LOOKUP_SID2 *)1;
            NTSTATUS noSids = ExAdvapiLsaLookupNames2((EX_LSA_HANDLE)0x1234, 0, 1, names, &domains, NULL);
            NTSTATUS noDomains = ExAdvapiLsaLookupNames2((EX_LSA_HANDLE)0x1234, 0, 1, names, NULL, &sids);
            int untouched = domains == (EX_LSA_REFERENCED_DOMAIN_LIST *)1 && sids == (LOOKUP_SID2 *)1;
            NTSTATUS tooMany = ExAdvapiLsaLookupNames2((EX_LSA_HANDLE)0x1234, 0, 0x5001, names, &domains, &sids);
            printf("%08x %08x %d %08x %d\n", (unsigned)noSids, (unsigned)noDomains, untouched, (unsigned)tooMany, domains == NULL && sids == NULL);
        } else {
            printf("ERR\n");
        }
    }
    return 0;
}
