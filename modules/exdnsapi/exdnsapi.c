/*===========================================================================
  exdnsapi.c -- ExDnsapi, the dnsapi.dll (DNS client) extension module for
                Windows 2000.

  Windows XP generalised DNS result freeing into a single entry point, DnsFree,
  that dispatches on a DNS_FREE_TYPE selector; Windows 2000 shipped only the
  older, record-list-specific DnsRecordListFree. Office 2010's licensing engine
  osppobjs.dll imports dnsapi!DnsFree by name (it resolves KMS SRV records via
  DnsQuery and frees the results with DnsFree), so on Windows 2000 osppobjs.dll
  fails to load for want of this one export. The build adds a forwarder to the
  system dnsapi.dll for DnsFree pointing here.

  DnsFree is exactly the dispatcher XP made it: for a record list it is the
  genuine Windows 2000 DnsRecordListFree; for a flat buffer it is the LocalFree
  that balances the DNS client's LocalAlloc. No DNS logic is reimplemented.
===========================================================================*/
#include "exdnsapi_private.h"

/* DNS_FREE_TYPE selector (windns.h). */
#define DnsFreeFlat                 0   /* a single flat buffer (LocalAlloc'd)  */
#define DnsFreeRecordList           1   /* a DNS_RECORD linked list             */
#define DnsFreeParsedMessageFields  2   /* fields inside a parsed message (XP+) */

/* Resolve kernel32's LocalFree and dnsapi's own DnsRecordListFree at call time.
   dnsapi.dll is necessarily loaded when our forwarded DnsFree is invoked (the
   caller imported dnsapi!DnsFree), so GetModuleHandle finds it without a load. */
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
/* LocalFree returns/takes HLOCAL (a handle == void*); excore.h has no HLOCAL
   alias, so the ABI-identical PVOID is used. */
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID);

typedef VOID (WINAPI *PFN_DnsRecordListFree)(PVOID pRecordList, int FreeType);

static const WCHAR kDnsapi[] = { 'd','n','s','a','p','i','.','d','l','l', 0 };

/* Fetch the genuine Windows 2000 DnsRecordListFree, caching the resolved
   pointer. Returns NULL only if dnsapi.dll is somehow not present. */
static PFN_DnsRecordListFree ResolveRecordListFree(void)
{
    static PFN_DnsRecordListFree cached = NULL;
    if (cached == NULL) {
        HMODULE dns = GetModuleHandleW(kDnsapi);
        if (dns == NULL)
            dns = LoadLibraryW(kDnsapi);
        if (dns != NULL)
            cached = (PFN_DnsRecordListFree)GetProcAddress(dns, "DnsRecordListFree");
    }
    return cached;
}

/*===========================================================================
  DnsFree (dnsapi.dll, Windows XP+). Frees a result previously returned by the
  DNS client, choosing the correct deallocation for FreeType:

    DnsFreeRecordList  -> DnsRecordListFree, the genuine W2K record-list freer
                          (walks the DNS_RECORD chain, freeing each node).
    DnsFreeFlat        -> LocalFree, balancing the DNS client's LocalAlloc of a
                          single flat buffer.
    DnsFreeParsedMessageFields -> a Windows 2000 DNS client never produces the
                          parsed-message form (DnsExtractRecordsFromMessage is
                          XP+), so nothing of this kind can exist to free here;
                          we take no action rather than risk freeing a buffer
                          with the wrong allocator.
    a structure of DnsQueryConfigAllocEx's, by its number
                       -> everything in it, too (exdnsapi_configinfo.c).

  A NULL pointer is a no-op, as in the real API.
===========================================================================*/
VOID WINAPI ExDnsapiDnsFree(PVOID pData, int FreeType)
{
    if (pData == NULL)
        return;

    switch (FreeType) {
    case DnsFreeRecordList: {
        PFN_DnsRecordListFree freeList = ResolveRecordListFree();
        if (freeList != NULL)
            freeList(pData, DnsFreeRecordList);
        break;
    }
    case DnsFreeFlat:
        LocalFree(pData);
        break;
    case EXDNS_CONFIG_NETWORK_INFORMATION:
    case EXDNS_CONFIG_ADAPTER_INFORMATION:
    case EXDNS_CONFIG_SEARCH_INFORMATION:
    case EXDNS_CONFIG_NETINFO:
        ExDnsFreeStructure(pData, (DWORD)FreeType);
        break;
    case DnsFreeParsedMessageFields:
    default:
        /* Not producible by the Windows 2000 DNS client; nothing to free. */
        break;
    }
}

/*===========================================================================
  DllEntry.
===========================================================================*/
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance; (void)reason; (void)reserved;
    return TRUE;
}
