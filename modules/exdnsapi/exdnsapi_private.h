/*===========================================================================
  exdnsapi_private.h -- what the parts of ExDnsapi share: the structures in
                        which Windows XP's dnsapi.dll gives the DNS client's
                        configuration to programs, and the functions around them.

  The layouts are those of Windows XP's windnsi.h structures, as its programs
  read them (dnsapi.dll 5.1.2600.5512; ipconfig, nslookup, ipnathlp). Windows
  2000's dnsapi has the first three as well. All texts are UTF-8, and every block,
  text and array is one of LocalAlloc's.
===========================================================================*/
#ifndef EXDNSAPI_PRIVATE_H
#define EXDNSAPI_PRIVATE_H

#include "excore.h"

/* IP4_ARRAY; the addresses are in network byte order. */
typedef struct _EXDNS_ADDRESSES {
    DWORD Count;
    DWORD Address[1];
} EXDNS_ADDRESSES;

/*---------------------------------------------------------------------------
  The public form: DNS_NETWORK_INFORMATION and what belongs to it.
---------------------------------------------------------------------------*/
typedef struct _EXDNS_SEARCH_INFORMATION {
    LPSTR PrimaryDomainName;                /* NULL: the computer has none                     */
    DWORD NameCount;
    LPSTR Names[1];                         /* what an unqualified name is tried with          */
} EXDNS_SEARCH_INFORMATION;

typedef struct _EXDNS_SERVER_INFORMATION {
    DWORD Address;
    DWORD Priority;
} EXDNS_SERVER_INFORMATION;

typedef struct _EXDNS_ADAPTER_INFORMATION {
    LPSTR                    GuidName;      /* "{...}": its key under Tcpip\Parameters\Interfaces */
    LPSTR                    DomainName;    /* the connection's own suffix, or NULL            */
    EXDNS_ADDRESSES         *Addresses;
    EXDNS_ADDRESSES         *SubnetMasks;
    DWORD                    InfoFlags;
    DWORD                    ServerCount;
    EXDNS_SERVER_INFORMATION Servers[1];
} EXDNS_ADAPTER_INFORMATION;

typedef struct _EXDNS_NETWORK_INFORMATION {
    EXDNS_SEARCH_INFORMATION  *Search;
    DWORD                      AdapterCount;
    EXDNS_ADAPTER_INFORMATION *Adapters[1]; /* those with DNS servers                          */
} EXDNS_NETWORK_INFORMATION;

/*---------------------------------------------------------------------------
  The DNS client's own form: DNS_NETINFO.
---------------------------------------------------------------------------*/
#define EXDNS_SEARCH_NAMES              50u

#define EXDNS_NAME_IS_PARENT            0x00080000u     /* made from the primary domain name    */
#define EXDNS_NO_SEARCH_LIST            0x00000800u     /* InfoFlags: nobody has configured one */

typedef struct _EXDNS_SEARCH_NAME {
    LPSTR Name;
    DWORD Flags;
} EXDNS_SEARCH_NAME;

typedef struct _EXDNS_SEARCH_LIST {
    LPSTR             PrimaryDomainName;
    DWORD             NameCount;
    DWORD             MostNames;
    DWORD             CurrentName;
    EXDNS_SEARCH_NAME Names[EXDNS_SEARCH_NAMES];
} EXDNS_SEARCH_LIST;

typedef struct _EXDNS_SERVER {
    DWORD Status;
    DWORD Priority;
    DWORD Address;
    DWORD Unused[3];
} EXDNS_SERVER;

typedef struct _EXDNS_ADAPTER {
    LPSTR            GuidName;
    LPSTR            DomainName;
    EXDNS_ADDRESSES *Addresses;
    EXDNS_ADDRESSES *SubnetMasks;
    DWORD            InterfaceIndex;
    DWORD            InfoFlags;
    DWORD            Unused[4];
    DWORD            ServerCount;
    DWORD            MostServers;
    EXDNS_SERVER     Servers[1];
} EXDNS_ADAPTER;

typedef struct _EXDNS_NETINFO {
    LPSTR              PrimaryDomainName;
    LPSTR              HostName;
    EXDNS_SEARCH_LIST *SearchList;
    DWORD              TimeStamp;           /* in seconds                                      */
    DWORD              InfoFlags;
    DWORD              Unused[2];
    DWORD              AdapterCount;
    DWORD              MostAdapters;
    EXDNS_ADAPTER     *Adapters[1];
} EXDNS_NETINFO;

typedef char NetInfoHasWindowsLayout[__builtin_offsetof(EXDNS_NETINFO, Adapters) == 0x24 &&
                                     __builtin_offsetof(EXDNS_ADAPTER, ServerCount) == 0x28 &&
                                     __builtin_offsetof(EXDNS_ADAPTER, Servers) == 0x30 &&
                                     sizeof(EXDNS_SERVER) == 0x18 && sizeof(EXDNS_SEARCH_LIST) == 0x1A0 ? 1 : -1];

/*---------------------------------------------------------------------------
  The configurations that are structures (DNS_CONFIG_TYPE), which are also the
  types DnsFree frees them by.
---------------------------------------------------------------------------*/
#define EXDNS_CONFIG_NETWORK_INFORMATION 0x10001u
#define EXDNS_CONFIG_ADAPTER_INFORMATION 0x10002u
#define EXDNS_CONFIG_SEARCH_INFORMATION  0x10003u
#define EXDNS_CONFIG_ADDRESSES           0x10004u
#define EXDNS_CONFIG_NETINFO             0x20001u

/* One of them (not the addresses, which are one block) with everything in it. */
void ExDnsFreeStructure(PVOID structure, DWORD configId);

/* One number of the configuration (exdnsapi_config.c): 0, or why it is not there -- *number is
   then the default. */
LONG ExDnsReadNumber(DWORD configId, LPCWSTR adapter, DWORD *number);

#endif /* EXDNSAPI_PRIVATE_H */
