/*===========================================================================
  exdnsapi_configinfo.c -- DnsQueryConfigAllocEx, DnsQueryConfig and
                           DnsFreeConfigStructure: what the DNS client knows of
                           the computer and its network.

  WHO CALLS THEM
  --------------
  Windows XP's ipconfig (the search list), nslookup (the DNS servers), the DNS
  providers of Winsock (mswsock.dll, winrnr.dll: the computer's names and
  addresses) and its Internet Connection Sharing (ipnathlp.dll). Windows 2000's
  own programs ask for the same by functions of their own, which Windows XP no
  longer has: DnsGetNetworkInformation, DnsGetHostName_W and others.

  WHAT WINDOWS XP DOES (dnsapi.dll 5.1.2600.5512, read with its symbols)
  --------------------------------------------------------------------
  DnsQueryConfig gives one item -- a name, the DNS servers, a number -- in a
  buffer, or in a block it allocates. DnsQueryConfigAllocEx always allocates; it
  also has the structures, which are not one block: DnsFreeConfigStructure, or
  DnsFree with the same number, frees them with everything in them.
      0..2         the primary domain name, as UTF-16, ANSI and UTF-8 text
      6            the DNS servers (IP4_ARRAY)
      9..11        numbers (exdnsapi_config.c)
      12..14       the computer's name; 15..17: with the domain name
      0x10001      the network: the search list, and each adapter that has DNS
                   servers
      0x10003      the search list alone
      0x10004      the computer's addresses (IP4_ARRAY)
      0x20001      the network in the DNS client's own form
  Anything else is ERROR_INVALID_PARAMETER. A name that the computer does not
  have gives ERROR_OUTOFMEMORY, and no adapter with a DNS server
  DNS_ERROR_NO_DNS_SERVERS.

  HOW IT IS DONE HERE
  -------------------
  Windows 2000's dnsapi.dll has the facts, and the same structures for the first
  two; its functions give them. So programs see the configuration that this DNS
  client works with. Windows 2000's DnsQueryConfig knows the first three groups
  only, without the computer's names, and counts a UTF-16 name's characters as
  bytes -- a program that gives a buffer gets half the name: it is replaced.
===========================================================================*/
#include "exdnsapi_private.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) PVOID   WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID memory);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) int     WINAPI MultiByteToWideChar(UINT codePage, DWORD flags, LPCSTR text, int bytes, LPWSTR wide, int characters);
__declspec(dllimport) int     WINAPI WideCharToMultiByte(UINT codePage, DWORD flags, LPCWSTR wide, int characters, LPSTR text, int bytes,
                                                         LPCSTR defaultCharacter, BOOL *isDefaultUsed);
__declspec(dllimport) int     WINAPI lstrlenW(LPCWSTR text);
__declspec(dllimport) int     WINAPI lstrlenA(LPCSTR text);
__declspec(dllimport) int     WINAPI lstrcmpiA(LPCSTR first, LPCSTR second);

typedef HANDLE HKEY;
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *opened);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY key, LPCWSTR name, PDWORD reserved, PDWORD type, BYTE *data, PDWORD bytes);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY key);

#define HKEY_LOCAL_MACHINE_             ((HKEY)(ULONG_PTR)0x80000002UL)
#define KEY_QUERY_VALUE_                0x00000001UL
#define LMEM_ZEROINIT_                  0x0040u
#define CP_ACP_                         0u
#define CP_UTF8_                        65001u

#define ERROR_OUTOFMEMORY_              14u
#define ERROR_INVALID_PARAMETER_        87u
#define ERROR_INSUFFICIENT_BUFFER_      122u
#define ERROR_BUFFER_OVERFLOW_          111u
#define ERROR_MORE_DATA_                234u
#define DNS_ERROR_NO_DNS_SERVERS_       9852u

/* DNS_CONFIG_TYPE, as far as the items are one block. */
#define CONFIG_PRIMARY_DOMAIN_W         0u              /* then the same as ANSI and as UTF-8       */
#define CONFIG_DNS_SERVERS              6u
#define CONFIG_FIRST_NUMBER             9u
#define CONFIG_LAST_NUMBER              11u
#define CONFIG_HOST_NAME_W              12u             /* then the same as ANSI and as UTF-8       */
#define CONFIG_FULL_HOST_NAME_W         15u             /* then the same as ANSI and as UTF-8       */
#define CONFIG_LAST_NAME                17u
#define CONFIG_FIRST_STRUCTURE          0x10000

/* DnsQueryConfig's flags: it allocates the item, with LocalAlloc or as dnsapi does, which is the same. */
#define CONFIG_FLAG_LOCAL_ALLOC         1u
#define CONFIG_FLAG_DNS_ALLOC           2u

/* DNS_MAX_NAME_BUFFER_LENGTH: a name in UTF-8 with its end. */
#define MOST_NAME_BYTES                 256

/*---------------------------------------------------------------------------
  Windows 2000's dnsapi.dll, loaded whenever one of its exports leads here.
---------------------------------------------------------------------------*/
typedef LPSTR                      (WINAPI     *PFN_DnsGetName)(void);
typedef DWORD                      (__fastcall *PFN_DnsGetAddresses)(EXDNS_ADDRESSES **addresses);
typedef EXDNS_NETWORK_INFORMATION *(WINAPI     *PFN_DnsGetNetworkInformation)(void);

static FARPROC Dnsapi(LPCSTR function)
{
    HMODULE dnsapi = GetModuleHandleW(L"dnsapi.dll");
    if (dnsapi == NULL) dnsapi = LoadLibraryW(L"dnsapi.dll");
    return dnsapi != NULL ? GetProcAddress(dnsapi, function) : NULL;
}

/* One of its lists of addresses, or NULL when it is empty. */
static EXDNS_ADDRESSES *ReadAddresses(LPCSTR function)
{
    PFN_DnsGetAddresses getAddresses = (PFN_DnsGetAddresses)Dnsapi(function);
    EXDNS_ADDRESSES *addresses = NULL;

    if (getAddresses == NULL || getAddresses(&addresses) != 0) return addresses;
    if (addresses != NULL) LocalFree(addresses);
    return NULL;
}

/* One of its names, in UTF-8. An empty one is none, as on Windows XP. */
static LPSTR ReadName(LPCSTR function)
{
    PFN_DnsGetName getName = (PFN_DnsGetName)Dnsapi(function);
    LPSTR name = getName != NULL ? getName() : NULL;

    if (name == NULL || name[0] != 0) return name;
    LocalFree(name);
    return NULL;
}

/*---------------------------------------------------------------------------
  Texts.
---------------------------------------------------------------------------*/
static void CopyBytes(void *to, const void *from, DWORD bytes)
{
    BYTE *target = (BYTE *)to;
    const BYTE *source = (const BYTE *)from;
    while (bytes-- != 0) *target++ = *source++;
}

static PVOID CopyOfBlock(const void *block, DWORD bytes)
{
    PVOID copy = LocalAlloc(0, bytes);
    if (copy != NULL) CopyBytes(copy, block, bytes);
    return copy;
}

static LPSTR CopyOfText(LPCSTR text)
{
    return text != NULL ? (LPSTR)CopyOfBlock(text, (DWORD)lstrlenA(text) + 1) : NULL;
}

static LPWSTR WideFromUtf8(LPCSTR text)
{
    int characters = MultiByteToWideChar(CP_UTF8_, 0, text, -1, NULL, 0);
    LPWSTR wide = characters > 0 ? (LPWSTR)LocalAlloc(0, (SIZE_T)characters * sizeof(WCHAR)) : NULL;
    if (wide != NULL) MultiByteToWideChar(CP_UTF8_, 0, text, -1, wide, characters);
    return wide;
}

static LPSTR AnsiFromWide(LPCWSTR wide)
{
    int bytes = WideCharToMultiByte(CP_ACP_, 0, wide, -1, NULL, 0, NULL, NULL);
    LPSTR text = bytes > 0 ? (LPSTR)LocalAlloc(0, (SIZE_T)bytes) : NULL;
    if (text != NULL) WideCharToMultiByte(CP_ACP_, 0, wide, -1, text, bytes, NULL, NULL);
    return text;
}

/*---------------------------------------------------------------------------
  The items that are one block.
---------------------------------------------------------------------------*/

/* The computer's name with its domain name; NULL without either, or when it gets too long. */
static LPSTR ReadFullHostName(void)
{
    LPSTR host = ReadName("DnsGetHostName_UTF8"), domain = ReadName("DnsGetPrimaryDomainName_UTF8"), full = NULL;

    if (host != NULL && domain != NULL) {
        int hostBytes = lstrlenA(host), domainBytes = lstrlenA(domain);
        if (host[hostBytes - 1] == '.') hostBytes--;
        if (hostBytes + 1 + domainBytes < MOST_NAME_BYTES) full = (LPSTR)LocalAlloc(0, (SIZE_T)(hostBytes + 1 + domainBytes + 1));
        if (full != NULL) {
            CopyBytes(full, host, (DWORD)hostBytes);
            full[hostBytes] = '.';
            CopyBytes(full + hostBytes + 1, domain, (DWORD)domainBytes + 1);
        }
    }
    if (host != NULL) LocalFree(host);
    if (domain != NULL) LocalFree(domain);
    return full;
}

/* One of the names, in the form that is asked for. */
static DWORD ReadNameItem(DWORD configId, PVOID *item, DWORD *itemBytes)
{
    DWORD first = configId >= CONFIG_FULL_HOST_NAME_W ? CONFIG_FULL_HOST_NAME_W
                : configId >= CONFIG_HOST_NAME_W      ? CONFIG_HOST_NAME_W : CONFIG_PRIMARY_DOMAIN_W;
    DWORD form = configId - first;                                          /* 0: UTF-16, 1: ANSI, 2: UTF-8 */
    LPSTR name = first == CONFIG_FULL_HOST_NAME_W ? ReadFullHostName()
               : ReadName(first == CONFIG_HOST_NAME_W ? "DnsGetHostName_UTF8" : "DnsGetPrimaryDomainName_UTF8");
    LPWSTR wide;

    if (name == NULL) return ERROR_OUTOFMEMORY_;                            /* as Windows XP says it */
    if (form != 2) {
        wide = WideFromUtf8(name);
        LocalFree(name);
        if (wide == NULL) return ERROR_OUTOFMEMORY_;
        if (form == 0) {
            *item = wide;
            *itemBytes = ((DWORD)lstrlenW(wide) + 1) * sizeof(WCHAR);
            return 0;
        }
        name = AnsiFromWide(wide);
        LocalFree(wide);
        if (name == NULL) return ERROR_OUTOFMEMORY_;
    }
    *item = name;
    *itemBytes = (DWORD)lstrlenA(name) + 1;
    return 0;
}

static BOOL IsItem(DWORD configId)
{
    return configId <= CONFIG_PRIMARY_DOMAIN_W + 2 || configId == CONFIG_DNS_SERVERS ||
           (configId >= CONFIG_FIRST_NUMBER && configId <= CONFIG_LAST_NAME);
}

/* An item in a block of its own, and its size. */
static DWORD ReadItem(DWORD configId, LPCWSTR adapter, PVOID *item, DWORD *itemBytes)
{
    EXDNS_ADDRESSES *servers;
    DWORD number, error;

    if (configId == CONFIG_DNS_SERVERS) {
        servers = ReadAddresses("DnsGetDnsServerList");
        if (servers == NULL) return DNS_ERROR_NO_DNS_SERVERS_;
        *item = servers;
        *itemBytes = (servers->Count + 1) * sizeof(DWORD);
        return 0;
    }
    if (configId < CONFIG_FIRST_NUMBER || configId > CONFIG_LAST_NUMBER) return ReadNameItem(configId, item, itemBytes);
    /* A number that nobody has set has a default, but Windows XP says that it is not there. */
    error = (DWORD)ExDnsReadNumber(configId, adapter, &number);
    if (error != 0) return error;
    *item = CopyOfBlock(&number, sizeof(number));
    *itemBytes = sizeof(number);
    return *item != NULL ? 0 : ERROR_OUTOFMEMORY_;
}

/* DnsQueryConfig (windns.h). `buffer` NULL: only the size is asked for. */
DWORD WINAPI ExDnsQueryConfig(DWORD configId, DWORD flags, LPCWSTR adapter, PVOID reserved, PVOID buffer, DWORD *bufferBytes)
{
    PVOID item = NULL;
    DWORD itemBytes = 0, available, error;

    (void)reserved;
    if (bufferBytes == NULL || !IsItem(configId)) return ERROR_INVALID_PARAMETER_;
    available = buffer != NULL ? *bufferBytes : 0;
    error = ReadItem(configId, adapter, &item, &itemBytes);
    if (error == 0 && buffer != NULL) {
        if ((flags & (CONFIG_FLAG_LOCAL_ALLOC | CONFIG_FLAG_DNS_ALLOC)) != 0) {
            if (available >= sizeof(PVOID)) {
                *(PVOID *)buffer = item;
                item = NULL;
            } else {
                error = ERROR_MORE_DATA_;
                itemBytes = sizeof(PVOID);
            }
        } else if (available >= itemBytes) {
            CopyBytes(buffer, item, itemBytes);
        } else {
            error = ERROR_MORE_DATA_;
        }
    }
    *bufferBytes = itemBytes;
    if (item != NULL) LocalFree(item);
    return error;
}

/*---------------------------------------------------------------------------
  The structures.
---------------------------------------------------------------------------*/
static void FreeBlock(PVOID block)
{
    if (block != NULL) LocalFree(block);
}

static void FreeSearchInformation(EXDNS_SEARCH_INFORMATION *search)
{
    DWORD index;
    if (search == NULL) return;
    FreeBlock(search->PrimaryDomainName);
    for (index = 0; index < search->NameCount; index++) FreeBlock(search->Names[index]);
    LocalFree(search);
}

/* The public form of an adapter and the DNS client's own one begin with the same four blocks. */
static void FreeAdapter(EXDNS_ADAPTER_INFORMATION *adapter)
{
    if (adapter == NULL) return;
    FreeBlock(adapter->GuidName);
    FreeBlock(adapter->DomainName);
    FreeBlock(adapter->Addresses);
    FreeBlock(adapter->SubnetMasks);
    LocalFree(adapter);
}

static void FreeNetworkInformation(EXDNS_NETWORK_INFORMATION *network)
{
    DWORD index;
    if (network == NULL) return;
    FreeSearchInformation(network->Search);
    for (index = 0; index < network->AdapterCount; index++) FreeAdapter(network->Adapters[index]);
    LocalFree(network);
}

static void FreeNetInfo(EXDNS_NETINFO *netInfo)
{
    DWORD index;
    if (netInfo == NULL) return;
    if (netInfo->SearchList != NULL) {
        FreeBlock(netInfo->SearchList->PrimaryDomainName);
        for (index = 0; index < netInfo->SearchList->NameCount; index++) FreeBlock(netInfo->SearchList->Names[index].Name);
        LocalFree(netInfo->SearchList);
    }
    FreeBlock(netInfo->PrimaryDomainName);
    FreeBlock(netInfo->HostName);
    for (index = 0; index < netInfo->AdapterCount; index++) FreeAdapter((EXDNS_ADAPTER_INFORMATION *)netInfo->Adapters[index]);
    LocalFree(netInfo);
}

void ExDnsFreeStructure(PVOID structure, DWORD configId)
{
    switch (configId) {
    case EXDNS_CONFIG_NETWORK_INFORMATION: FreeNetworkInformation((EXDNS_NETWORK_INFORMATION *)structure); break;
    case EXDNS_CONFIG_ADAPTER_INFORMATION: FreeAdapter((EXDNS_ADAPTER_INFORMATION *)structure);            break;
    case EXDNS_CONFIG_SEARCH_INFORMATION:  FreeSearchInformation((EXDNS_SEARCH_INFORMATION *)structure);   break;
    case EXDNS_CONFIG_NETINFO:             FreeNetInfo((EXDNS_NETINFO *)structure);                        break;
    default:                               FreeBlock(structure);                                           break;
    }
}

/* Windows 2000's own network information. Without an adapter there is none, as on Windows XP; and
   there is a search list even when no name is in it. NULL: the last error says why. */
static EXDNS_NETWORK_INFORMATION *ReadNetworkInformation(void)
{
    PFN_DnsGetNetworkInformation getNetworkInformation = (PFN_DnsGetNetworkInformation)Dnsapi("DnsGetNetworkInformation");
    EXDNS_NETWORK_INFORMATION *network = getNetworkInformation != NULL ? getNetworkInformation() : NULL;

    if (network == NULL || network->AdapterCount == 0) {
        FreeNetworkInformation(network);
        SetLastError(DNS_ERROR_NO_DNS_SERVERS_);
        return NULL;
    }
    if (network->Search == NULL)
        network->Search = (EXDNS_SEARCH_INFORMATION *)LocalAlloc(LMEM_ZEROINIT_, sizeof(EXDNS_SEARCH_INFORMATION));
    if (network->Search == NULL) {
        FreeNetworkInformation(network);
        SetLastError(ERROR_OUTOFMEMORY_);
        return NULL;
    }
    return network;
}

static EXDNS_SEARCH_INFORMATION *ReadSearchInformation(void)
{
    EXDNS_NETWORK_INFORMATION *network = ReadNetworkInformation();
    EXDNS_SEARCH_INFORMATION *search;

    if (network == NULL) return NULL;
    search = network->Search;
    network->Search = NULL;
    FreeNetworkInformation(network);
    return search;
}

/*---------------------------------------------------------------------------
  The network in the DNS client's own form, made from the public one.
---------------------------------------------------------------------------*/

/* The interface's number, which IP Helper knows it by: 0 when it does not. */
typedef struct _EXDNS_IP_ADAPTER_INFO {                 /* IP_ADAPTER_INFO (iptypes.h) up to the index */
    struct _EXDNS_IP_ADAPTER_INFO *Next;
    DWORD ComboIndex;
    CHAR  AdapterName[260];
    CHAR  Description[132];
    UINT  AddressLength;
    BYTE  Address[8];
    DWORD Index;
} EXDNS_IP_ADAPTER_INFO;

typedef DWORD (WINAPI *PFN_GetAdaptersInfo)(EXDNS_IP_ADAPTER_INFO *adapters, ULONG *bytes);

static EXDNS_IP_ADAPTER_INFO *ReadIpAdapters(void)
{
    HMODULE ipHelper = LoadLibraryW(L"iphlpapi.dll");
    PFN_GetAdaptersInfo getAdaptersInfo = ipHelper != NULL ? (PFN_GetAdaptersInfo)GetProcAddress(ipHelper, "GetAdaptersInfo") : NULL;
    EXDNS_IP_ADAPTER_INFO *adapters = NULL;
    ULONG bytes = 4096;
    DWORD error = ERROR_BUFFER_OVERFLOW_;
    int attempt;

    /* A second time when it did not fit, and once more in case an adapter came meanwhile. */
    for (attempt = 0; attempt < 3 && getAdaptersInfo != NULL &&
                      (error == ERROR_BUFFER_OVERFLOW_ || error == ERROR_INSUFFICIENT_BUFFER_); attempt++) {
        FreeBlock(adapters);
        adapters = (EXDNS_IP_ADAPTER_INFO *)LocalAlloc(LMEM_ZEROINIT_, bytes);
        if (adapters == NULL) return NULL;
        error = getAdaptersInfo(adapters, &bytes);
    }
    if (error == 0) return adapters;
    FreeBlock(adapters);
    return NULL;
}

static EXDNS_ADAPTER *AdapterInOwnForm(const EXDNS_ADAPTER_INFORMATION *from, const EXDNS_IP_ADAPTER_INFO *ipAdapter)
{
    EXDNS_ADAPTER *adapter = (EXDNS_ADAPTER *)LocalAlloc(
        LMEM_ZEROINIT_, __builtin_offsetof(EXDNS_ADAPTER, Servers) + from->ServerCount * sizeof(EXDNS_SERVER));
    DWORD index;

    if (adapter == NULL) return NULL;
    adapter->GuidName = CopyOfText(from->GuidName);
    adapter->DomainName = CopyOfText(from->DomainName);
    if (from->Addresses != NULL)
        adapter->Addresses = (EXDNS_ADDRESSES *)CopyOfBlock(from->Addresses, (from->Addresses->Count + 1) * sizeof(DWORD));
    if (from->SubnetMasks != NULL)
        adapter->SubnetMasks = (EXDNS_ADDRESSES *)CopyOfBlock(from->SubnetMasks, (from->SubnetMasks->Count + 1) * sizeof(DWORD));
    adapter->InfoFlags = from->InfoFlags;
    for (; ipAdapter != NULL && adapter->GuidName != NULL; ipAdapter = ipAdapter->Next)
        if (lstrcmpiA(ipAdapter->AdapterName, adapter->GuidName) == 0) { adapter->InterfaceIndex = ipAdapter->Index; break; }
    adapter->ServerCount = adapter->MostServers = from->ServerCount;
    for (index = 0; index < from->ServerCount; index++) {
        adapter->Servers[index].Priority = from->Servers[index].Priority;
        adapter->Servers[index].Address = from->Servers[index].Address;
    }
    return adapter;
}

/* Whether somebody has typed a search list, in the properties of TCP/IP. */
static BOOL IsSearchListConfigured(void)
{
    WCHAR first[2] = { 0, 0 };
    DWORD bytes = sizeof(first);
    HKEY key;
    LONG error;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, L"System\\CurrentControlSet\\Services\\Tcpip\\Parameters", 0, KEY_QUERY_VALUE_, &key) != 0)
        return FALSE;
    error = RegQueryValueExW(key, L"SearchList", NULL, NULL, (BYTE *)first, &bytes);
    RegCloseKey(key);
    return error == (LONG)ERROR_MORE_DATA_ || (error == 0 && first[0] != 0);
}

/* "b.c" is a parent of "a.b.c". */
static BOOL IsParentOf(LPCSTR name, LPCSTR primaryDomainName)
{
    int nameBytes = lstrlenA(name), primaryBytes = primaryDomainName != NULL ? lstrlenA(primaryDomainName) : 0;
    return primaryBytes > nameBytes && primaryDomainName[primaryBytes - nameBytes - 1] == '.' &&
           lstrcmpiA(primaryDomainName + primaryBytes - nameBytes, name) == 0;
}

/* The search list. When nobody has configured one, it is the primary domain name and its parents;
   the public form has the adapters' domain names, too, which belong to the adapters here. */
static EXDNS_SEARCH_LIST *SearchListInOwnForm(const EXDNS_SEARCH_INFORMATION *from, BOOL isConfigured)
{
    EXDNS_SEARCH_LIST *list = (EXDNS_SEARCH_LIST *)LocalAlloc(LMEM_ZEROINIT_, sizeof(EXDNS_SEARCH_LIST));
    DWORD index;

    if (list == NULL) return NULL;
    list->PrimaryDomainName = CopyOfText(from->PrimaryDomainName);
    list->MostNames = EXDNS_SEARCH_NAMES;
    for (index = 0; index < from->NameCount && list->NameCount < EXDNS_SEARCH_NAMES; index++) {
        LPCSTR name = from->Names[index];
        BOOL isParent = name != NULL && IsParentOf(name, from->PrimaryDomainName);
        if (name == NULL) continue;
        if (!isConfigured && !isParent &&
            (from->PrimaryDomainName == NULL || lstrcmpiA(name, from->PrimaryDomainName) != 0))
            continue;
        list->Names[list->NameCount].Name = CopyOfText(name);
        if (list->Names[list->NameCount].Name == NULL) break;
        list->Names[list->NameCount].Flags = !isConfigured && isParent ? EXDNS_NAME_IS_PARENT : 0;
        list->NameCount++;
    }
    return list;
}

static EXDNS_NETINFO *ReadNetInfo(void)
{
    EXDNS_NETWORK_INFORMATION *network = ReadNetworkInformation();
    EXDNS_IP_ADAPTER_INFO *ipAdapters;
    EXDNS_NETINFO *netInfo;
    BOOL isConfigured;
    DWORD index;

    if (network == NULL) return NULL;
    netInfo = (EXDNS_NETINFO *)LocalAlloc(LMEM_ZEROINIT_, __builtin_offsetof(EXDNS_NETINFO, Adapters) +
                                                          network->AdapterCount * sizeof(EXDNS_ADAPTER *));
    if (netInfo != NULL) {
        isConfigured = IsSearchListConfigured();
        netInfo->PrimaryDomainName = CopyOfText(network->Search->PrimaryDomainName);
        netInfo->HostName = ReadName("DnsGetHostName_UTF8");
        netInfo->SearchList = SearchListInOwnForm(network->Search, isConfigured);
        netInfo->TimeStamp = GetTickCount() / 1000;
        netInfo->InfoFlags = isConfigured ? 0 : EXDNS_NO_SEARCH_LIST;
        netInfo->MostAdapters = network->AdapterCount;
        ipAdapters = ReadIpAdapters();
        for (index = 0; index < network->AdapterCount; index++) {
            EXDNS_ADAPTER *adapter = network->Adapters[index] != NULL ? AdapterInOwnForm(network->Adapters[index], ipAdapters) : NULL;
            if (adapter != NULL) netInfo->Adapters[netInfo->AdapterCount++] = adapter;
        }
        FreeBlock(ipAdapters);
    } else {
        SetLastError(ERROR_OUTOFMEMORY_);
    }
    FreeNetworkInformation(network);
    return netInfo;
}

/*---------------------------------------------------------------------------
  The entry points.
---------------------------------------------------------------------------*/

/* DnsQueryConfigAllocEx (windnsi.h): an item, or one of the structures. With `isForLocalFree` the
   caller frees it with LocalFree, so a structure is refused. */
PVOID WINAPI ExDnsQueryConfigAllocEx(DWORD configId, LPCWSTR adapter, BOOL isForLocalFree)
{
    PVOID item = NULL;
    DWORD itemBytes, error;

    if ((LONG)configId < CONFIG_FIRST_STRUCTURE) {
        error = IsItem(configId) ? ReadItem(configId, adapter, &item, &itemBytes) : ERROR_INVALID_PARAMETER_;
        if (error != 0) SetLastError(error);
        return item;
    }
    if (!isForLocalFree) {
        switch (configId) {
        case EXDNS_CONFIG_NETWORK_INFORMATION: return ReadNetworkInformation();
        case EXDNS_CONFIG_SEARCH_INFORMATION:  return ReadSearchInformation();
        case EXDNS_CONFIG_ADDRESSES:           return ReadAddresses("DnsGetIpAddressList");
        case EXDNS_CONFIG_NETINFO:             return ReadNetInfo();
        default:                               break;
        }
    }
    SetLastError(ERROR_INVALID_PARAMETER_);
    return NULL;
}

/* DnsFreeConfigStructure (windnsi.h). */
VOID WINAPI ExDnsFreeConfigStructure(PVOID structure, DWORD configId)
{
    if (structure != NULL) ExDnsFreeStructure(structure, configId);
}
