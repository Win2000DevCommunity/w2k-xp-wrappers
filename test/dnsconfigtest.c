/*===========================================================================
  dnsconfigtest.c -- DNSCONF.EXE: what Windows XP's dnsapi.dll tells programs
                     about the DNS client's configuration (DnsQueryConfigAllocEx,
                     DnsFreeConfigStructure, DnsQueryConfig, DnsFree).

  WHAT
  ----
    names       the computer's name, its domain name and both together, as UTF-16,
                ANSI and UTF-8 text: what GetComputerNameEx says;
    addresses   the DNS servers and the computer's addresses: what IP Helper says;
    network     the structures (0x10001, 0x10003, 0x20001): the same facts, the
                search list, the adapters' names and numbers;
    refused     numbers there are not, a structure for LocalFree, no size;
    buffer      DnsQueryConfig: the size, a buffer that is too small, one that fits,
                a block it allocates;
    configured  the same once more in a program of its own while the computer has a
                domain name and a search list (the registry is put back afterwards);
    stress      for some time: threads that ask for everything and free it again in
                every way. Every answer is the same as before, and no memory is lost.

  The same answers on Windows XP SP3 and on Windows 2000 with ExWrapper.

  Usage:  DNSCONF [SECONDS]      SECONDS: how long the stress lasts (20)
          DNSCONF ANSWERS        only says what the answers are, to compare two
                                 computers
  Output: see testkit.h.
===========================================================================*/
#define TEST_NAME "DNSCONF"
#include "testkit.h"

/* windnsi.h, as Windows XP's programs know it. The structures' texts are UTF-8. */
typedef struct { DWORD Count; DWORD Address[1]; } ADDRESSES;
typedef struct { LPSTR PrimaryDomainName; DWORD NameCount; LPSTR Names[1]; } SEARCH_INFORMATION;
typedef struct { DWORD Address, Priority; } SERVER_INFORMATION;
typedef struct { LPSTR GuidName, DomainName; ADDRESSES *Addresses, *SubnetMasks; DWORD InfoFlags, ServerCount;
                 SERVER_INFORMATION Servers[1]; } ADAPTER_INFORMATION;
typedef struct { SEARCH_INFORMATION *Search; DWORD AdapterCount; ADAPTER_INFORMATION *Adapters[1]; } NETWORK_INFORMATION;
typedef struct { LPSTR Name; DWORD Flags; } SEARCH_NAME;
typedef struct { LPSTR PrimaryDomainName; DWORD NameCount, MostNames, CurrentName; SEARCH_NAME Names[50]; } SEARCH_LIST;
typedef struct { DWORD Status, Priority, Address, Unused[3]; } SERVER;
typedef struct { LPSTR GuidName, DomainName; ADDRESSES *Addresses, *SubnetMasks; DWORD InterfaceIndex, InfoFlags, Unused[4], ServerCount,
                 MostServers; SERVER Servers[1]; } ADAPTER;
typedef struct { LPSTR PrimaryDomainName, HostName; SEARCH_LIST *SearchList; DWORD TimeStamp, InfoFlags, Unused[2], AdapterCount,
                 MostAdapters; ADAPTER *Adapters[1]; } NETINFO;

/* iptypes.h */
typedef struct _ADDRESS_TEXT { struct _ADDRESS_TEXT *Next; CHAR Address[16], Mask[16]; DWORD Context; } ADDRESS_TEXT;
typedef struct _IP_ADAPTER { struct _IP_ADAPTER *Next; DWORD ComboIndex; CHAR Name[260], Description[132]; UINT AddressLength; BYTE Address[8];
                             DWORD Index; UINT Type, DhcpEnabled; ADDRESS_TEXT *Current; ADDRESS_TEXT Addresses; } IP_ADAPTER;
typedef struct { CHAR HostName[132], DomainName[132]; ADDRESS_TEXT *Current; ADDRESS_TEXT Servers; UINT NodeType; } IP_PARAMETERS;

typedef PVOID (WINAPI *QUERY_ALLOC)(DWORD configId, LPCWSTR adapter, BOOL isForLocalFree);
typedef VOID  (WINAPI *FREE_STRUCTURE)(PVOID structure, DWORD configId);
typedef VOID  (WINAPI *DNS_FREE)(PVOID data, DWORD freeType);
typedef DWORD (WINAPI *QUERY_CONFIG)(DWORD configId, DWORD flags, LPCWSTR adapter, PVOID reserved, PVOID buffer, DWORD *bytes);
typedef DWORD (WINAPI *GET_ADAPTERS)(IP_ADAPTER *adapters, DWORD *bytes);
typedef DWORD (WINAPI *GET_PARAMETERS)(IP_PARAMETERS *parameters, DWORD *bytes);
typedef LONG  (WINAPI *QUERY_PROCESS)(HANDLE process, DWORD informationClass, PVOID information, DWORD bytes, DWORD *returned);
typedef VOID  (WINAPI *NOTIFY_RESOLVER)(DWORD flags, PVOID reserved);

__declspec(dllimport) PVOID WINAPI LocalFree(PVOID);
__declspec(dllimport) BOOL  WINAPI GetComputerNameExW(DWORD, LPWSTR, DWORD *);
__declspec(dllimport) int   WINAPI WideCharToMultiByte(UINT, DWORD, LPCWSTR, int, LPSTR, int, LPCSTR, BOOL *);
__declspec(dllimport) int   WINAPI MultiByteToWideChar(UINT, DWORD, LPCSTR, int, LPWSTR, int);
__declspec(dllimport) LONG  WINAPI RegOpenKeyExW(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
__declspec(dllimport) LONG  WINAPI RegQueryValueExW(HANDLE, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
__declspec(dllimport) LONG  WINAPI RegSetValueExW(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
__declspec(dllimport) LONG  WINAPI RegDeleteValueW(HANDLE, LPCWSTR);
__declspec(dllimport) LONG  WINAPI RegCloseKey(HANDLE);

static QUERY_ALLOC    g_queryAlloc;
static FREE_STRUCTURE g_freeStructure;
static DNS_FREE       g_dnsFree;
static QUERY_CONFIG   g_queryConfig;

#define NETWORK                         0x10001u
#define SEARCH                          0x10003u
#define IP_ADDRESSES                    0x10004u
#define OWN_FORM                        0x20001u
#define ERROR_OUTOFMEMORY_              14u
#define ERROR_INVALID_PARAMETER_        87u
#define ERROR_MORE_DATA_                234u
#define DNS_ERROR_NO_DNS_SERVERS_       9852u
#define CP_UTF8_                        65001u
#define DNS_FREE_FLAT                   0u
#define NAME_IS_PARENT                  0x00080000u
#define NO_SEARCH_LIST                  0x00000800u
#define MARKER                          0x20001234u     /* a last error nobody sets */

static const WCHAR kTcpipKey[] = L"System\\CurrentControlSet\\Services\\Tcpip\\Parameters";

static PVOID Query(DWORD configId, BOOL isForLocalFree, DWORD *error)
{
    PVOID item;
    SetLastError(MARKER);
    item = g_queryAlloc(configId, NULL, isForLocalFree);
    *error = item != NULL ? 0 : GetLastError();
    return item;
}

static BOOL IsSameText(LPCSTR first, LPCSTR second)
{
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}
static DWORD TextLength(LPCSTR text) { DWORD length = 0; while (text[length] != 0) length++; return length; }

/* The text in UTF-16: a static buffer for each of the callers in turn. */
static LPCWSTR Widened(LPCSTR text, UINT codePage)
{
    static WCHAR buffers[4][600];
    static LONG volatile turn;
    WCHAR *wide = buffers[InterlockedIncrement(&turn) & 3];
    if (text == NULL) return NULL;
    wide[0] = 0;
    MultiByteToWideChar(codePage, 0, text, -1, wide, 600);
    return wide;
}

/* A UTF-8 text is that UTF-16 text; or there is neither. */
static BOOL IsTextOrNone(LPCSTR text, LPCWSTR expected)
{
    return text == NULL || expected == NULL ? text == NULL && expected == NULL : IsSameWide(Widened(text, CP_UTF8_), expected);
}

static BOOL AreSameOrNone(LPCSTR first, LPCSTR second)
{
    return first == NULL || second == NULL ? first == second : IsSameText(first, second);
}

/* "192.168.0.1" in network byte order. */
static DWORD AddressOf(LPCSTR text)
{
    DWORD address = 0, part = 0, shift = 0;
    for (;; text++) {
        if (*text >= '0' && *text <= '9') { part = part * 10 + (DWORD)(*text - '0'); continue; }
        address |= part << shift;
        shift += 8;
        part = 0;
        if (*text != '.' || shift > 24) return address;
    }
}

static BOOL HasAddress(const ADDRESSES *addresses, DWORD address)
{
    DWORD index;
    for (index = 0; addresses != NULL && index < addresses->Count; index++) if (addresses->Address[index] == address) return TRUE;
    return FALSE;
}

/*--------------------------------------------------------------------------- answers ------------*/
/* One line: "DNSCONF: INFO answers: 0x10001 server 10.0.2.3 0". */
static void Tell(DWORD configId, const char *what, LPCWSTR text, const DWORD *numbers, DWORD count)
{
    char line[TEST_LINE_BYTES], *at = PutNumber(PutText(line, TEST_NAME ": INFO answers: 0x"), configId, 16);
    at = PutText(PutText(at, " "), what);
    if (text != NULL) at = PutText(PutWide(PutText(at, " \""), text, 80), "\"");
    for (; count != 0; count--, numbers++) at = PutNumber(PutText(at, " "), *numbers, 16);
    PutText(at, "\r\n");
    Say(line);
}

static void TellAddresses(DWORD configId, const char *what, const ADDRESSES *addresses)
{
    if (addresses == NULL) Tell(configId, what, L"(none)", NULL, 0);
    else                   Tell(configId, what, NULL, &addresses->Count, addresses->Count < 8 ? addresses->Count + 1 : 9);
}

static void TellSearch(DWORD configId, const SEARCH_INFORMATION *search)
{
    DWORD index;
    if (search == NULL) { Tell(configId, "search: none", NULL, NULL, 0); return; }
    Tell(configId, "primary domain", Widened(search->PrimaryDomainName, CP_UTF8_), NULL, 0);
    Tell(configId, "names", NULL, &search->NameCount, 1);
    for (index = 0; index < search->NameCount && index < 8; index++) Tell(configId, "name", Widened(search->Names[index], CP_UTF8_), NULL, 0);
}

static void TellNetwork(const NETWORK_INFORMATION *network)
{
    DWORD adapter, server;
    TellSearch(NETWORK, network->Search);
    Tell(NETWORK, "adapters", NULL, &network->AdapterCount, 1);
    for (adapter = 0; adapter < network->AdapterCount; adapter++) {
        const ADAPTER_INFORMATION *of = network->Adapters[adapter];
        Tell(NETWORK, "adapter's name, letters", NULL, &(DWORD){ TextLength(of->GuidName) }, 1);
        Tell(NETWORK, "adapter's domain", Widened(of->DomainName, CP_UTF8_), NULL, 0);
        TellAddresses(NETWORK, "adapter's addresses", of->Addresses);
        TellAddresses(NETWORK, "adapter's masks", of->SubnetMasks);
        Tell(NETWORK, "adapter's flags and servers", NULL, &of->InfoFlags, 2);
        for (server = 0; server < of->ServerCount; server++) Tell(NETWORK, "server and its priority", NULL, &of->Servers[server].Address, 2);
    }
}

static void TellOwnForm(const NETINFO *netInfo)
{
    DWORD index, server;
    Tell(OWN_FORM, "primary domain", Widened(netInfo->PrimaryDomainName, CP_UTF8_), NULL, 0);
    Tell(OWN_FORM, "host", Widened(netInfo->HostName, CP_UTF8_), NULL, 0);
    Tell(OWN_FORM, "flags", NULL, &netInfo->InfoFlags, 3);
    Tell(OWN_FORM, "adapters, room", NULL, &netInfo->AdapterCount, 2);
    if (netInfo->SearchList != NULL) {
        Tell(OWN_FORM, "search list's domain", Widened(netInfo->SearchList->PrimaryDomainName, CP_UTF8_), NULL, 0);
        Tell(OWN_FORM, "names, room, current", NULL, &netInfo->SearchList->NameCount, 3);
        for (index = 0; index < netInfo->SearchList->NameCount && index < 8; index++)
            Tell(OWN_FORM, "name", Widened(netInfo->SearchList->Names[index].Name, CP_UTF8_), &netInfo->SearchList->Names[index].Flags, 1);
    }
    for (index = 0; index < netInfo->AdapterCount; index++) {
        const ADAPTER *of = netInfo->Adapters[index];
        Tell(OWN_FORM, "adapter's domain", Widened(of->DomainName, CP_UTF8_), NULL, 0);
        TellAddresses(OWN_FORM, "adapter's addresses", of->Addresses);
        TellAddresses(OWN_FORM, "adapter's masks", of->SubnetMasks);
        Tell(OWN_FORM, "adapter's index, flags, more, servers, room", NULL, &of->InterfaceIndex, 8);
        for (server = 0; server < of->ServerCount; server++) Tell(OWN_FORM, "server", NULL, &of->Servers[server].Status, 6);
    }
}

static void TellAnswers(void)
{
    static const DWORD kMore[] = { 0x10000, NETWORK, 0x10002, SEARCH, IP_ADDRESSES, 0x10005, 0x20000, OWN_FORM, 0x20002, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF };
    DWORD index, configId, isForLocalFree, error;
    for (index = 0; index < 22 + sizeof(kMore) / sizeof(kMore[0]); index++) {
        configId = index < 22 ? index : kMore[index - 22];
        for (isForLocalFree = 0; isForLocalFree < 2; isForLocalFree++) {
            PVOID item = Query(configId, isForLocalFree, &error);
            if (item == NULL) { Tell(configId, isForLocalFree ? "(LocalFree) error" : "error", NULL, &error, 1); continue; }
            if (isForLocalFree) { Tell(configId, "(LocalFree) there", NULL, NULL, 0); LocalFree(item); continue; }
            if (configId == 0 || configId == 12 || configId == 15) Tell(configId, "text", (LPCWSTR)item, NULL, 0);
            else if (configId == 6 || configId == IP_ADDRESSES) TellAddresses(configId, "addresses", (const ADDRESSES *)item);
            else if (configId >= 9 && configId <= 11) Tell(configId, "number", NULL, (const DWORD *)item, 1);
            else if (configId == NETWORK) TellNetwork((const NETWORK_INFORMATION *)item);
            else if (configId == SEARCH) TellSearch(SEARCH, (const SEARCH_INFORMATION *)item);
            else if (configId == OWN_FORM) TellOwnForm((const NETINFO *)item);
            else if (configId < 22) Tell(configId, "text", Widened((LPCSTR)item, 0), NULL, 0);
            else Tell(configId, "there", NULL, NULL, 0);
            if (configId >= 0x10000) g_freeStructure(item, configId);
            else                     g_dnsFree(item, DNS_FREE_FLAT);
        }
    }
}

/*--------------------------------------------------------------------------- names --------------*/
/* One name in its three forms; `expected` is empty when the computer has none. */
static void CheckName(DWORD firstId, LPCWSTR expected, const char *what)
{
    static const char *const kForms[] = { ", UTF-16", ", ANSI", ", UTF-8" };
    char  text[TEST_LINE_BYTES];
    DWORD form, error;
    for (form = 0; form < 3; form++) {
        PVOID item = Query(firstId + form, FALSE, &error);
        PutText(PutText(text, what), kForms[form]);
        if (expected[0] == 0) {
            CheckValue(error, ERROR_OUTOFMEMORY_, "names", text);
        } else {
            LPCWSTR wide = item == NULL ? NULL : form == 0 ? (LPCWSTR)item : Widened((LPCSTR)item, form == 1 ? 0 : CP_UTF8_);
            Check(wide != NULL && IsSameWide(wide, expected), "names", text, item == NULL ? error : WideLength(wide));
        }
        if (item != NULL) g_dnsFree(item, DNS_FREE_FLAT);
        item = Query(firstId + form, TRUE, &error);
        if (item != NULL && LocalFree(item) != NULL) Check(FALSE, "names", "LocalFree takes it", GetLastError());
    }
}

static WCHAR g_hostName[300], g_domainName[300], g_fullName[300];

static void TestNames(void)
{
    DWORD characters = 300;
    if (!GetComputerNameExW(1 /* ComputerNameDnsHostname */, g_hostName, &characters)) g_hostName[0] = 0;
    characters = 300;
    if (!GetComputerNameExW(2 /* ComputerNameDnsDomain */, g_domainName, &characters)) g_domainName[0] = 0;
    g_fullName[0] = 0;
    if (g_domainName[0] != 0) { AppendWide(g_fullName, g_hostName); AppendWide(g_fullName, L"."); AppendWide(g_fullName, g_domainName); }
    Info("names", "the computer has a domain name (letters)", WideLength(g_domainName));
    CheckName(12, g_hostName, "the computer's name");
    CheckName(0, g_domainName, "its domain name");
    CheckName(15, g_fullName, "both");
}

/*--------------------------------------------------------------------------- addresses, network --*/
static BYTE g_adapters[16384];                          /* IP_ADAPTER_INFO and FIXED_INFO of IP Helper */
static union { IP_PARAMETERS Parameters; BYTE Room[8192]; } g_parameters;

static const IP_ADAPTER *IpAdapterNamed(LPCSTR name)
{
    const IP_ADAPTER *adapter = (const IP_ADAPTER *)g_adapters;
    for (; adapter != NULL; adapter = adapter->Next) if (IsSameText(adapter->Name, name)) return adapter;
    return NULL;
}

static BOOL ReadIpHelper(void)
{
    GET_ADAPTERS getAdapters = (GET_ADAPTERS)Routine(L"iphlpapi.dll", "GetAdaptersInfo");
    GET_PARAMETERS getParameters = (GET_PARAMETERS)Routine(L"iphlpapi.dll", "GetNetworkParams");
    DWORD bytes = sizeof(g_adapters), more = sizeof(g_parameters);
    return getAdapters != NULL && getParameters != NULL && getAdapters((IP_ADAPTER *)g_adapters, &bytes) == 0 &&
           getParameters(&g_parameters.Parameters, &more) == 0;
}

static void TestAddresses(void)
{
    DWORD error, count = 0, wrong = 0;
    ADDRESSES *servers = (ADDRESSES *)Query(6, FALSE, &error), *own = (ADDRESSES *)Query(IP_ADDRESSES, FALSE, &error);
    const ADDRESS_TEXT *text;
    const IP_ADAPTER *adapter;

    for (text = &g_parameters.Parameters.Servers; text != NULL; text = text->Next) {
        if (AddressOf(text->Address) == 0) continue;
        count++;
        if (!HasAddress(servers, AddressOf(text->Address))) wrong++;
    }
    if (count == 0) Check(servers == NULL, "addresses", "no DNS server", 0);
    else            Check(servers != NULL && servers->Count == count && wrong == 0, "addresses", "the DNS servers", count);
    for (count = wrong = 0, adapter = (const IP_ADAPTER *)g_adapters; adapter != NULL; adapter = adapter->Next)
        for (text = &adapter->Addresses; text != NULL; text = text->Next) {
            if (AddressOf(text->Address) == 0) continue;
            count++;
            if (!HasAddress(own, AddressOf(text->Address))) wrong++;
        }
    Check(own != NULL && own->Count == count && wrong == 0, "addresses", "the computer's own", count);
    if (servers != NULL) g_dnsFree(servers, DNS_FREE_FLAT);
    g_freeStructure(own, IP_ADDRESSES);
}

/* The names an unqualified name is tried with, as the registry says; FALSE when nobody has configured them. */
static BOOL ReadConfiguredList(WCHAR names[8][80], DWORD *count)
{
    static WCHAR list[600];
    DWORD bytes = sizeof(list) - sizeof(WCHAR), at, start = 0;
    HANDLE key;
    *count = 0;
    memset(list, 0, sizeof(list));
    if (RegOpenKeyExW((HANDLE)(ULONG_PTR)0x80000002u, kTcpipKey, 0, 1 /* KEY_QUERY_VALUE */, &key) != 0) return FALSE;
    RegQueryValueExW(key, L"SearchList", NULL, NULL, (BYTE *)list, &bytes);
    RegCloseKey(key);
    for (at = 0; *count < 8; at++) {
        if (list[at] != 0 && list[at] != ',' && list[at] != ' ') continue;
        if (at != start) {
            DWORD index;
            for (index = 0; start + index < at && index < 79; index++) names[*count][index] = list[start + index];
            names[(*count)++][index] = 0;
        }
        if (list[at] == 0) break;
        start = at + 1;
    }
    return *count != 0;
}

static void TestNetwork(void)
{
    static WCHAR configured[8][80];
    DWORD error, index, server, configuredCount, wrong = 0;
    BOOL  isConfigured = ReadConfiguredList(configured, &configuredCount);
    NETWORK_INFORMATION *network = (NETWORK_INFORMATION *)Query(NETWORK, FALSE, &error);
    SEARCH_INFORMATION *search;
    NETINFO *netInfo;
    LPCWSTR domain = g_domainName[0] != 0 ? g_domainName : NULL;

    if (network == NULL) {                              /* a computer without a DNS server */
        CheckValue(error, DNS_ERROR_NO_DNS_SERVERS_, "network", "no adapter with a DNS server, error");
        Check(Query(SEARCH, FALSE, &error) == NULL, "network", "... then no search list", error);
        Check(Query(OWN_FORM, FALSE, &error) == NULL, "network", "... and no other form", error);
        return;
    }
    search = (SEARCH_INFORMATION *)Query(SEARCH, FALSE, &error);
    netInfo = (NETINFO *)Query(OWN_FORM, FALSE, &error);
    if (!Check(search != NULL && netInfo != NULL && network->Search != NULL && netInfo->SearchList != NULL, "network", "all three are there", error))
        return;

    /* The search list. */
    Check(IsTextOrNone(network->Search->PrimaryDomainName, domain) && IsTextOrNone(search->PrimaryDomainName, domain) &&
          IsTextOrNone(netInfo->PrimaryDomainName, domain) && IsTextOrNone(netInfo->SearchList->PrimaryDomainName, domain), "network",
          "the domain name in all of them", 0);
    for (index = 0; index < search->NameCount; index++)
        if (index >= network->Search->NameCount || !IsSameText(search->Names[index], network->Search->Names[index])) wrong++;
    Check(search->NameCount == network->Search->NameCount && wrong == 0, "network", "the search list alone is the network's, names", search->NameCount);
    if (isConfigured) {
        for (wrong = index = 0; index < configuredCount; index++)
            if (index >= search->NameCount || !IsTextOrNone(search->Names[index], configured[index])) wrong++;
        Check(search->NameCount == configuredCount && wrong == 0, "network", "... and what is configured", configuredCount);
        for (wrong = index = 0; index < configuredCount; index++)
            if (index >= netInfo->SearchList->NameCount || netInfo->SearchList->Names[index].Flags != 0 ||
                !IsTextOrNone(netInfo->SearchList->Names[index].Name, configured[index])) wrong++;
        Check(netInfo->SearchList->NameCount == configuredCount && wrong == 0, "network", "... in the other form, too", configuredCount);
    } else if (domain != NULL) {
        Check(search->NameCount >= 1 && IsTextOrNone(search->Names[0], domain), "network", "... begins with the domain name", search->NameCount);
    }
    CheckValue(netInfo->InfoFlags & NO_SEARCH_LIST, isConfigured ? 0 : NO_SEARCH_LIST, "network", "nobody has configured a list, flag");
    CheckValue(netInfo->SearchList->MostNames, 50, "network", "the list has room for");
    Check(IsTextOrNone(netInfo->HostName, g_hostName), "network", "the computer's name", 0);

    /* The adapters. */
    Check(network->AdapterCount >= 1 && network->AdapterCount == netInfo->AdapterCount, "network", "adapters with DNS servers", network->AdapterCount);
    for (index = 0; index < network->AdapterCount && index < netInfo->AdapterCount; index++) {
        const ADAPTER_INFORMATION *of = network->Adapters[index];
        const ADAPTER *own = netInfo->Adapters[index];
        const IP_ADAPTER *ip = IpAdapterNamed(own->GuidName);
        const ADDRESS_TEXT *text;
        DWORD count = 0;
        Check(AreSameOrNone(of->GuidName, own->GuidName) && ip != NULL, "network", "an adapter that IP Helper knows", index);
        if (ip == NULL) continue;
        CheckValue(own->InterfaceIndex, ip->Index, "network", "... with its number");
        for (wrong = 0, text = &ip->Addresses; text != NULL; text = text->Next, count++)
            if (!HasAddress(of->Addresses, AddressOf(text->Address)) || !HasAddress(own->Addresses, AddressOf(text->Address)) ||
                !HasAddress(of->SubnetMasks, AddressOf(text->Mask)) || !HasAddress(own->SubnetMasks, AddressOf(text->Mask))) wrong++;
        Check(wrong == 0 && of->Addresses->Count == count, "network", "... its addresses and masks", count);
        for (wrong = server = 0; server < of->ServerCount; server++)
            if (server >= own->ServerCount || own->Servers[server].Address != of->Servers[server].Address || of->Servers[server].Address == 0) wrong++;
        Check(of->ServerCount >= 1 && own->ServerCount == of->ServerCount && wrong == 0, "network", "... its DNS servers", of->ServerCount);
        Check(AreSameOrNone(of->DomainName, own->DomainName), "network", "... its own domain name", of->DomainName != NULL);
    }
    g_freeStructure(search, SEARCH);
    g_dnsFree(network, NETWORK);
    g_freeStructure(netInfo, OWN_FORM);
}

/*--------------------------------------------------------------------------- refused, buffer ----*/
static void TestRefused(void)
{
    static const DWORD kNone[] = { 3, 4, 5, 7, 8, 18, 19, 100, 0xFFFF, 0x10000, 0x10002, 0x10005, 0x20000, 0x20002, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF };
    static const DWORD kStructures[] = { NETWORK, SEARCH, IP_ADDRESSES, OWN_FORM };
    DWORD index, error, wrong = 0, bytes = 0;
    for (index = 0; index < sizeof(kNone) / sizeof(kNone[0]); index++)
        if (Query(kNone[index], FALSE, &error) != NULL || error != ERROR_INVALID_PARAMETER_) { Info("refused", "not refused", kNone[index]); wrong++; }
    CheckValue(wrong, 0, "refused", "numbers there are not, those that were not refused");
    for (wrong = index = 0; index < 4; index++)
        if (Query(kStructures[index], TRUE, &error) != NULL || error != ERROR_INVALID_PARAMETER_) wrong++;
    CheckValue(wrong, 0, "refused", "a structure for LocalFree, those that were not refused");
    CheckValue(g_queryConfig(12, 0, NULL, NULL, NULL, NULL), ERROR_INVALID_PARAMETER_, "refused", "DnsQueryConfig without a size, error");
    CheckValue(g_queryConfig(NETWORK, 0, NULL, NULL, NULL, &bytes), ERROR_INVALID_PARAMETER_, "refused", "... for a structure, error");
    CheckValue(g_queryConfig(3, 0, NULL, NULL, NULL, &bytes), ERROR_INVALID_PARAMETER_, "refused", "... for a number there is not, error");
    g_freeStructure(NULL, NETWORK);
    g_freeStructure(NULL, 77);
    g_dnsFree(NULL, OWN_FORM);
    Check(TRUE, "refused", "nothing is freed for no structure", 0);
}

static void TestBuffer(void)
{
    WCHAR wide[300];
    CHAR  text[300];
    DWORD bytes = 0, needed = (WideLength(g_hostName) + 1) * sizeof(WCHAR), error, servers[64];
    PVOID block = NULL;
    ADDRESSES *expected;

    CheckValue(g_queryConfig(12, 0, NULL, NULL, NULL, &bytes), 0, "buffer", "only the size, error");
    CheckValue(bytes, needed, "buffer", "... bytes");
    bytes = needed - 2;
    CheckValue(g_queryConfig(12, 0, NULL, NULL, wide, &bytes), ERROR_MORE_DATA_, "buffer", "too small, error");
    CheckValue(bytes, needed, "buffer", "... and the size that is needed");
    bytes = needed;
    wide[needed / 2] = 0x5555;
    CheckValue(g_queryConfig(12, 0, NULL, NULL, wide, &bytes), 0, "buffer", "as large as it has to be, error");
    Check(IsSameWide(wide, g_hostName) && wide[needed / 2] == 0x5555, "buffer", "... the name, and nothing behind it, bytes", bytes);
    bytes = sizeof(text);
    CheckValue(g_queryConfig(14, 0, NULL, NULL, text, &bytes), 0, "buffer", "in UTF-8, error");
    CheckValue(bytes, TextLength(text) + 1, "buffer", "... bytes");
    bytes = sizeof(block);
    CheckValue(g_queryConfig(12, 1 /* DNS_CONFIG_FLAG_ALLOC */, NULL, NULL, &block, &bytes), 0, "buffer", "in a block of its own, error");
    Check(block != NULL && IsSameWide((LPCWSTR)block, g_hostName), "buffer", "... the name", bytes);
    CheckValue(bytes, needed, "buffer", "... bytes");
    if (block != NULL) LocalFree(block);
    block = NULL;
    bytes = 2;
    CheckValue(g_queryConfig(12, 1, NULL, NULL, &block, &bytes), ERROR_MORE_DATA_, "buffer", "no room for the pointer, error");
    Check(block == NULL && bytes == sizeof(PVOID), "buffer", "... and its size, bytes", bytes);
    expected = (ADDRESSES *)Query(6, FALSE, &error);
    bytes = sizeof(servers);
    error = g_queryConfig(6, 0, NULL, NULL, servers, &bytes);
    if (expected == NULL) {
        CheckValue(error, DNS_ERROR_NO_DNS_SERVERS_, "buffer", "no DNS servers, error");
    } else {
        CheckValue(error, 0, "buffer", "the DNS servers, error");
        Check(servers[0] == expected->Count && servers[1] == expected->Address[0] && bytes == (expected->Count + 1) * sizeof(DWORD), "buffer",
              "... they are the same, bytes", bytes);
        g_dnsFree(expected, DNS_FREE_FLAT);
    }
}

/*--------------------------------------------------------------------------- configured ---------*/
typedef struct { LPCWSTR Name; LPCWSTR Value; WCHAR Before[300]; DWORD Bytes, Type; BOOL WasThere; } SETTING;

/* The DNS client's service reads its configuration again, as after a change in the properties of TCP/IP. */
static void TellService(void)
{
    NOTIFY_RESOLVER notify = (NOTIFY_RESOLVER)Routine(L"dnsapi.dll", "DnsNotifyResolver");
    if (notify != NULL) notify(0, NULL);
    Sleep(3000);
}

static void TestConfigured(void)
{
    static SETTING settings[] = { { L"Domain", L"lab.department.exwrapper.example" }, { L"SearchList", L"first.example,second.example,third.example" } };
    HANDLE key, program;
    DWORD index, failures = 0xFFFFFFFFu, round;

    if (!Check(RegOpenKeyExW((HANDLE)(ULONG_PTR)0x80000002u, kTcpipKey, 0, 3 /* KEY_QUERY_VALUE | KEY_SET_VALUE */, &key) == 0, "configured",
               "the configuration can be changed", 0))
        return;
    for (index = 0; index < 2; index++) {
        settings[index].Bytes = sizeof(settings[index].Before);
        settings[index].WasThere = RegQueryValueExW(key, settings[index].Name, NULL, &settings[index].Type, (BYTE *)settings[index].Before,
                                                    &settings[index].Bytes) == 0;
    }
    for (round = 0; round < 2; round++) {               /* a domain name; a search list as well */
        RegSetValueExW(key, settings[round].Name, 0, 1 /* REG_SZ */, (const BYTE *)settings[round].Value,
                       (DWORD)(WideLength(settings[round].Value) + 1) * sizeof(WCHAR));
        TellService();
        program = StartMyself(round == 0 ? L"ONCE DOMAIN" : L"ONCE SEARCHLIST");
        if (program != NULL) {
            if (WaitForSingleObject(program, 60000) == WAIT_OBJECT_0_) GetExitCodeProcess(program, &failures);
            CloseHandle(program);
        }
        CheckValue(failures, 0, "configured", round == 0 ? "with a domain name, what was wrong" : "with a search list, too, what was wrong");
        failures = 0xFFFFFFFFu;
    }
    for (index = 0; index < 2; index++) {
        if (settings[index].WasThere) RegSetValueExW(key, settings[index].Name, 0, settings[index].Type, (const BYTE *)settings[index].Before,
                                                     settings[index].Bytes);
        else                          RegDeleteValueW(key, settings[index].Name);
    }
    RegCloseKey(key);
    TellService();
}

/*--------------------------------------------------------------------------- stress -------------*/
#define STRESS_THREADS                  8u
static LONG volatile g_isOver, g_queries, g_wrongAnswers;
static const DWORD kAll[] = { 0, 1, 2, 6, 9, 10, 11, 12, 13, 14, 15, 16, 17, NETWORK, SEARCH, IP_ADDRESSES, OWN_FORM, 3, 0x10002 };
#define ALL (sizeof(kAll) / sizeof(kAll[0]))
static DWORD g_expected[ALL];                           /* the error, or a sum over what is there */

static DWORD SumOfWide(LPCWSTR text, DWORD sum)
{
    for (; text != NULL && *text != 0; text++) sum = sum * 31 + *text;
    return sum * 31 + (text != NULL);
}
static DWORD SumOfBytes(LPCSTR text, DWORD sum)
{
    for (; text != NULL && *text != 0; text++) sum = sum * 31 + (BYTE)*text;
    return sum * 31 + (text != NULL);
}
static DWORD SumOfAddresses(const ADDRESSES *addresses, DWORD sum)
{
    DWORD index;
    for (index = 0; addresses != NULL && index < addresses->Count; index++) sum = sum * 31 + addresses->Address[index];
    return sum;
}
static DWORD SumOfSearch(const SEARCH_INFORMATION *search, DWORD sum)
{
    DWORD index;
    sum = SumOfBytes(search->PrimaryDomainName, sum);
    for (index = 0; index < search->NameCount; index++) sum = SumOfBytes(search->Names[index], sum);
    return sum;
}
static DWORD SumOfItem(DWORD configId, const void *item)
{
    DWORD sum = configId, index, server;
    if (configId == 0 || configId == 12 || configId == 15) return SumOfWide((LPCWSTR)item, sum);
    if (configId == 6 || configId == IP_ADDRESSES) return SumOfAddresses((const ADDRESSES *)item, sum);
    if (configId >= 9 && configId <= 11) return sum * 31 + *(const DWORD *)item;
    if (configId == SEARCH) return SumOfSearch((const SEARCH_INFORMATION *)item, sum);
    if (configId == NETWORK) {
        const NETWORK_INFORMATION *network = (const NETWORK_INFORMATION *)item;
        sum = SumOfSearch(network->Search, sum);
        for (index = 0; index < network->AdapterCount; index++) {
            const ADAPTER_INFORMATION *of = network->Adapters[index];
            sum = SumOfAddresses(of->SubnetMasks, SumOfAddresses(of->Addresses, SumOfBytes(of->DomainName, SumOfBytes(of->GuidName, sum))));
            for (server = 0; server < of->ServerCount; server++) sum = sum * 31 + of->Servers[server].Address;
        }
        return sum;
    }
    if (configId == OWN_FORM) {
        const NETINFO *netInfo = (const NETINFO *)item;
        sum = SumOfBytes(netInfo->HostName, SumOfBytes(netInfo->PrimaryDomainName, sum));
        for (index = 0; index < netInfo->SearchList->NameCount; index++) sum = SumOfBytes(netInfo->SearchList->Names[index].Name, sum);
        for (index = 0; index < netInfo->AdapterCount; index++) {
            const ADAPTER *of = netInfo->Adapters[index];
            sum = SumOfAddresses(of->SubnetMasks, SumOfAddresses(of->Addresses, SumOfBytes(of->DomainName, SumOfBytes(of->GuidName, sum))));
            for (server = 0; server < of->ServerCount; server++) sum = sum * 31 + of->Servers[server].Address;
        }
        return sum;
    }
    return SumOfBytes((LPCSTR)item, sum);
}

/* Asks for an item, frees it in the way that `turn` says, and gives its sum or the error. */
static DWORD AskAndFree(DWORD configId, DWORD turn)
{
    BOOL  isForLocalFree = configId < 0x10000 && (turn & 1);
    DWORD error, sum;
    PVOID item = Query(configId, isForLocalFree, &error), copy = NULL;
    if (item == NULL) return error;
    sum = SumOfItem(configId, item);
    if (isForLocalFree)          LocalFree(item);
    else if (configId < 0x10000) g_dnsFree(item, DNS_FREE_FLAT);
    else if (turn & 1)           g_dnsFree(item, configId == IP_ADDRESSES ? DNS_FREE_FLAT : configId);
    else                         g_freeStructure(item, configId);
    if (configId < 0x10000 && (turn & 2)) {             /* the same through DnsQueryConfig */
        DWORD bytes = sizeof(copy);
        error = g_queryConfig(configId, 1, NULL, NULL, &copy, &bytes);
        if (error != 0 || copy == NULL || SumOfItem(configId, copy) != sum) return 0;
        LocalFree(copy);
    }
    return sum;
}

static DWORD WINAPI StressThread(PVOID parameter)
{
    DWORD turn = (DWORD)(ULONG_PTR)parameter * 5, answer;
    while (!g_isOver) {
        DWORD index = turn % ALL;
        answer = AskAndFree(kAll[index], turn / ALL);
        InterlockedIncrement(&g_queries);
        if (answer != g_expected[index] && InterlockedIncrement(&g_wrongAnswers) <= 5) Info("stress", "another answer than before", kAll[index]);
        turn++;
    }
    return 0;
}

/* The private memory of this program, in kilobytes. */
static DWORD PrivateKilobytes(void)
{
    QUERY_PROCESS query = (QUERY_PROCESS)Routine(L"ntdll.dll", "NtQueryInformationProcess");
    DWORD counters[11];
    return query != NULL && query(GetCurrentProcess(), 3 /* ProcessVmCounters */, counters, sizeof(counters), NULL) >= 0 ? counters[9] / 1024 : 0;
}

static void TestStress(DWORD seconds)
{
    HANDLE threads[STRESS_THREADS];
    DWORD index, kilobytes, handles, after;
    for (index = 0; index < ALL; index++) g_expected[index] = AskAndFree(kAll[index], 0);
    for (index = 0; index < STRESS_THREADS; index++) threads[index] = CreateThread(NULL, 0, StressThread, (PVOID)(ULONG_PTR)index, 0, NULL);
    Sleep(seconds * 250);                               /* the heap has its size by then */
    kilobytes = PrivateKilobytes();
    handles = HandlesOfPrograms(L"DNSCONF.EXE");
    Sleep(seconds * 750);
    after = PrivateKilobytes();
    Info("stress", "private memory after a quarter of the time, kilobytes", kilobytes);
    Check(after <= kilobytes + 256, "stress", "and at its end", after);
    Info("stress", "handles after a quarter of the time", handles);
    after = HandlesOfPrograms(L"DNSCONF.EXE");
    Check(after <= handles + 10, "stress", "and at its end", after);
    g_isOver = 1;
    WaitForMultipleObjects(STRESS_THREADS, threads, TRUE, 60000);
    for (index = 0; index < STRESS_THREADS; index++) CloseHandle(threads[index]);
    Check(g_queries > 200, "stress", "questions", (DWORD)g_queries);
    CheckValue((DWORD)g_wrongAnswers, 0, "stress", "other answers than before");
}

/* The entry: there is no C runtime. */
void __cdecl start(void)
{
    LPCWSTR arguments = TestArguments();
    DWORD   seconds;

    g_queryAlloc = (QUERY_ALLOC)Routine(L"dnsapi.dll", "DnsQueryConfigAllocEx");
    g_freeStructure = (FREE_STRUCTURE)Routine(L"dnsapi.dll", "DnsFreeConfigStructure");
    g_dnsFree = (DNS_FREE)Routine(L"dnsapi.dll", "DnsFree");
    g_queryConfig = (QUERY_CONFIG)Routine(L"dnsapi.dll", "DnsQueryConfig");
    if (g_testsFailed != 0) ExitProcess(TestResult());
    if (arguments[0] == 'A') { TellAnswers(); ExitProcess(0); }
    Check(ReadIpHelper(), "addresses", "IP Helper knows the adapters", 0);
    TestNames();
    TestAddresses();
    TestNetwork();
    if (arguments[0] == 'O') {                          /* ONCE: with a changed configuration */
        TellAnswers();
        ExitProcess((DWORD)g_testsFailed);
    }
    TestRefused();
    TestBuffer();
    TestConfigured();
    seconds = WideToNumber(arguments);
    TestStress(seconds != 0 ? seconds : 20);
    ExitProcess(TestResult());
}
