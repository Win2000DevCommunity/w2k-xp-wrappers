/*===========================================================================
  nlatest.c -- on-target test of Windows XP's Network Location Awareness
               name space (NS_NLA) through Winsock 2 (NLATEST.EXE).

  Windows XP answers WSALookupServiceBegin/Next/End with dwNameSpace NS_NLA
  with the networks the machine is connected to, tells a program when they
  change (WSANSPIoctl, SIO_NSP_NOTIFY_CHANGE) and what changed (the next
  WSALookupServiceNext: RESULT_IS_ADDED / _CHANGED / _DELETED), and lets
  WSASetService give a network a friendly name for the user or for all users.
  Chromium -- Steam's web browser -- asks it whether there is any network at
  all. Windows 2000 has no NS_NLA; ExWrapper adds Windows XP's: the provider
  in ExWsock (exwsock_nla.c), WSANSPIoctl and the lookup that stays on the
  provider after a notification (exwsock_nsquery.c, behind the augmented
  ws2_32.dll), the service in ExSvcHost (exsvchost_nla.c).

  Every expectation below is what Windows XP SP3 answers (checked on the XP
  reference machine, with and without a network card); what depends on the
  machine -- its adapters, their DNS suffixes, whether a DNS server answers
  -- is read from the machine the way Windows XP's NLA reads it:
    * arguments: the errors Begin, Next, End, WSANSPIoctl and WSASetService
      give for wrong arguments and flags;
    * the listing: one network per adapter with an address, named after its
      DNS suffix (Interfaces\<adapter>\Domain, else DhcpDomain) or its
      subnet, RESULT_IS_ADDED, the sizes XP gives, an NLA_INTERFACE blob
      naming the adapter; with LUP_DEEP also NLA_CONNECTIVITY (ad hoc
      without a gateway; the Internet "no" when time.windows.com does not
      resolve);
    * Chromium's question: Begin(LUP_RETURN_ALL) + one Next(LUP_RETURN_NAME)
      in a buffer of WSAQUERYSET + 256 bytes -- a network, or WSA_E_NO_MORE
      without one;
    * the parts asked for only; a buffer too small (WSAEFAULT and the size,
      the network kept for the next call);
    * notifications: a pending one completes only when the network list
      changes, is refused a second time on the same lookup, and is
      cancelled by WSALookupServiceEnd -- as an event, an APC, a completion
      port packet and a window message;
    * changes, end to end through the service: an all-users friendly name
      for a network that is not connected is a network of its own (the
      notification fires; the next Next reports it added, then deleted when
      the name goes); a user's friendly name for such a network is listed
      after the networks and reported added, then changed; with a network
      card, naming the connected network reports it changed, with its
      friendly name, and changed again when the name goes.
  It removes every name it registers (and leaves a network the user already
  named alone).

  Results go to the console and to COM1, one "NLATEST: PASS|FAIL <check>"
  line each (what was answered when it fails), "NLATEST: INFO" lines with the
  networks as found, then "NLATEST: RESULT pass=<n> fail=<m>". The exit code
  is the number of failures.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI SleepEx(DWORD, BOOL);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI ResetEvent(HANDLE);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) HANDLE  WINAPI CreateIoCompletionPort(HANDLE, HANDLE, ULONG_PTR, DWORD);
__declspec(dllimport) BOOL    WINAPI GetQueuedCompletionStatus(HANDLE, DWORD *, ULONG_PTR *, PVOID *, DWORD);
__declspec(dllimport) int     WINAPI MultiByteToWideChar(UINT, DWORD, const char *, int, WCHAR *, int);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExA(PVOID, const char *, DWORD, DWORD, PVOID *);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(PVOID, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
__declspec(dllimport) LONG    WINAPI RegCloseKey(PVOID);
__declspec(dllimport) PVOID   WINAPI CreateWindowExW(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int,
                                                     PVOID, PVOID, PVOID, PVOID);
__declspec(dllimport) BOOL    WINAPI DestroyWindow(PVOID);
__declspec(dllimport) BOOL    WINAPI PeekMessageW(PVOID, PVOID, UINT, UINT, UINT);

#define GENERIC_WRITE_           0x40000000UL
#define OPEN_EXISTING_           3UL
#define HKEY_CURRENT_USER_       ((PVOID)(ULONG_PTR)0x80000001u)
#define HKEY_LOCAL_MACHINE_      ((PVOID)(ULONG_PTR)0x80000002u)
#define KEY_READ_                0x00020019u
#define WAIT_OBJECT_0_           0u
#define WAIT_TIMEOUT_            258u
#define PM_REMOVE_               1u
#define HWND_MESSAGE_            ((PVOID)(LONG_PTR)-3)
#define WM_APP_                  0x8000u
#define CP_ACP_                  0u
#define ERROR_OPERATION_ABORTED_ 995u

/* Where Windows XP keeps the friendly names, under HKLM (all users) and
   HKCU (the user); the same path in every language edition. */
static const char kFriendlyNamesKey[] = "Software\\Microsoft\\Windows NT\\CurrentVersion\\Network\\Location Awareness";

/*---------------------------------------------------------------------------
  winsock2.h / nspapi.h (the Windows XP layouts).
---------------------------------------------------------------------------*/
typedef struct _GUID_ { DWORD Data1; WORD Data2; WORD Data3; BYTE Data4[8]; } GUID_;
typedef struct _AFPROTOCOLS_ { INT iAddressFamily; INT iProtocol; } AFPROTOCOLS_;
typedef struct _BLOB_ { ULONG cbSize; BYTE *pBlobData; } BLOB_;
typedef struct _WSAQUERYSETW_ {
    DWORD         dwSize;
    LPWSTR        lpszServiceInstanceName;
    GUID_        *lpServiceClassId;
    PVOID         lpVersion;
    LPWSTR        lpszComment;
    DWORD         dwNameSpace;
    GUID_        *lpNSProviderId;
    LPWSTR        lpszContext;
    DWORD         dwNumberOfProtocols;
    AFPROTOCOLS_ *lpafpProtocols;
    LPWSTR        lpszQueryString;
    DWORD         dwNumberOfCsAddrs;
    PVOID         lpcsaBuffer;
    DWORD         dwOutputFlags;
    BLOB_        *lpBlob;
} WSAQUERYSETW_;
typedef struct _WSAOVERLAPPED_ { ULONG_PTR Internal; ULONG_PTR InternalHigh; DWORD Offset; DWORD OffsetHigh;
                                 HANDLE hEvent; } WSAOVERLAPPED_;
typedef VOID (WINAPI *COMPLETION_ROUTINE_)(DWORD error, DWORD transferred, WSAOVERLAPPED_ *overlapped, DWORD flags);
typedef struct _WSACOMPLETION_ {
    DWORD Type;
    union {
        struct { PVOID hWnd; UINT uMsg; ULONG_PTR context; } WindowMessage;
        struct { WSAOVERLAPPED_ *lpOverlapped; } Event;
        struct { WSAOVERLAPPED_ *lpOverlapped; COMPLETION_ROUTINE_ lpfnCompletionProc; } Apc;
        struct { WSAOVERLAPPED_ *lpOverlapped; HANDLE hPort; ULONG_PTR Key; } Port;
    } Parameters;
} WSACOMPLETION_;
typedef struct _MSG_ { PVOID hwnd; UINT message; ULONG_PTR wParam; LONG_PTR lParam; DWORD time; LONG x, y; } MSG_;

#define NS_NLA_                 15u
#define NSP_NOTIFY_IMMEDIATELY_ 0u
#define NSP_NOTIFY_HWND_        1u
#define NSP_NOTIFY_EVENT_       2u
#define NSP_NOTIFY_PORT_        3u
#define NSP_NOTIFY_APC_         4u
#define LUP_DEEP_               0x0001u
#define LUP_CONTAINERS_         0x0002u
#define LUP_RETURN_NAME_        0x0010u
#define LUP_RETURN_TYPE_        0x0020u
#define LUP_RETURN_COMMENT_     0x0080u
#define LUP_RETURN_ADDR_        0x0100u
#define LUP_RETURN_BLOB_        0x0200u
#define LUP_RETURN_ALL_         0x0FF0u
#define LUP_FLUSHPREVIOUS_      0x2000u
#define RESULT_IS_ADDED_        0x0010u
#define RESULT_IS_CHANGED_      0x0020u
#define RESULT_IS_DELETED_      0x0040u
#define RNRSERVICE_REGISTER_    0
#define RNRSERVICE_DEREGISTER_  1
#define RNRSERVICE_DELETE_      2
#define NLA_ALLUSERS_NETWORK_   0x00000001u
#define NLA_FRIENDLY_NAME_      0x00000002u
#define SIO_NSP_NOTIFY_CHANGE_  0x88000019u
#define AF_INET_                2
#define AF_INET6_               23
#define IPPROTO_TCP_            6

/* NLA_BLOB types and the sizes Windows XP gives them. */
#define NLA_INTERFACE_          1u
#define NLA_CONNECTIVITY_       3u
#define NLA_INTERFACE_BYTES_    0x118u
#define NLA_CONNECTIVITY_BYTES_ 0x14u
/* Next counts room for a BLOB and its alignment whenever blobs are asked
   for, also for a network that has none: sizeof(BLOB) + 3. */
#define BLOB_ROOM_              0xBu

#define WSA_INVALID_HANDLE_     6u
#define WSA_IO_PENDING_         997u
#define WSAEFAULT_              10014u
#define WSAEINVAL_              10022u
#define WSAEWOULDBLOCK_         10035u
#define WSAEALREADY_            10037u
#define WSAEOPNOTSUPP_          10045u
#define WSASERVICE_NOT_FOUND_   10108u
#define WSA_E_NO_MORE_          10110u
#define WSANO_DATA_             11004u
#define STATUS_PENDING_         0x00000103u
#define STATUS_CANCELLED_       0xC0000120u

typedef int (WINAPI *PFN_WSAStartup)(WORD, PVOID);
typedef int (WINAPI *PFN_WSAGetLastError)(void);
typedef int (WINAPI *PFN_WSALookupServiceBeginW)(WSAQUERYSETW_ *, DWORD, HANDLE *);
typedef int (WINAPI *PFN_WSALookupServiceNextW)(HANDLE, DWORD, DWORD *, WSAQUERYSETW_ *);
typedef int (WINAPI *PFN_WSALookupServiceEnd)(HANDLE);
typedef int (WINAPI *PFN_WSASetServiceW)(WSAQUERYSETW_ *, int, DWORD);
typedef int (WINAPI *PFN_WSANSPIoctl)(HANDLE, DWORD, PVOID, DWORD, PVOID, DWORD, DWORD *, WSACOMPLETION_ *);
typedef ULONG (WINAPI *PFN_inet_addr)(const char *);
typedef char *(WINAPI *PFN_inet_ntoa)(ULONG);

/* iphlpapi.h / windns.h: the parts read here. */
typedef struct _IP_ADDR_STRING_ { struct _IP_ADDR_STRING_ *Next; char IpAddress[16]; char IpMask[16]; DWORD Context; }
        IP_ADDR_STRING_;
typedef struct _IP_ADAPTER_INFO_ {
    struct _IP_ADAPTER_INFO_ *Next; DWORD ComboIndex; char AdapterName[260]; char Description[132];
    UINT AddressLength; BYTE Address[8]; DWORD Index; UINT Type; UINT DhcpEnabled; PVOID CurrentIpAddress;
    IP_ADDR_STRING_ IpAddressList; IP_ADDR_STRING_ GatewayList; IP_ADDR_STRING_ DhcpServer; BOOL HaveWins;
    IP_ADDR_STRING_ PrimaryWinsServer; IP_ADDR_STRING_ SecondaryWinsServer; long LeaseObtained; long LeaseExpires;
} IP_ADAPTER_INFO_;
typedef struct _IP_PER_ADAPTER_INFO_ { UINT AutoconfigEnabled; UINT AutoconfigActive; IP_ADDR_STRING_ *CurrentDnsServer;
                                       IP_ADDR_STRING_ DnsServerList; } IP_PER_ADAPTER_INFO_;
typedef DWORD (WINAPI *PFN_GetAdaptersInfo)(IP_ADAPTER_INFO_ *, ULONG *);
typedef DWORD (WINAPI *PFN_GetPerAdapterInfo)(ULONG, IP_PER_ADAPTER_INFO_ *, ULONG *);
typedef DWORD (WINAPI *PFN_GetBestInterface)(ULONG, DWORD *);
typedef struct _DNS_RECORD_ { struct _DNS_RECORD_ *pNext; char *pName; WORD wType; WORD wDataLength; DWORD Flags;
                              DWORD dwTtl; DWORD dwReserved; DWORD IpAddress; } DNS_RECORD_;
typedef LONG (WINAPI *PFN_DnsQuery_A)(const char *, WORD, DWORD, PVOID, DNS_RECORD_ **, PVOID *);
typedef VOID (WINAPI *PFN_DnsRecordListFree)(DNS_RECORD_ *, int);
#define DNS_TYPE_A_             1u
#define DNS_QUERY_BYPASS_CACHE_ 0x8u
#define DNS_SECTION_ANSWER_     1u

static struct {
    PFN_WSAStartup             startup;
    PFN_WSAGetLastError        lastError;
    PFN_WSALookupServiceBeginW begin;
    PFN_WSALookupServiceNextW  next;
    PFN_WSALookupServiceEnd    end;
    PFN_WSASetServiceW         setService;
    PFN_WSANSPIoctl            ioctl;          /* Windows XP's; NULL where ws2_32 has none */
    PFN_inet_addr              inet_addr;
    PFN_inet_ntoa              inet_ntoa;
    PFN_GetAdaptersInfo        getAdaptersInfo;
    PFN_GetPerAdapterInfo      getPerAdapterInfo;
    PFN_GetBestInterface       getBestInterface;
    PFN_DnsQuery_A             dnsQuery;
    PFN_DnsRecordListFree      dnsRecordListFree;
} g_api;

static GUID_ kNlaServiceClass = { 0x0037e515, 0xb5c9, 0x4a43, { 0xba,0xda,0x8b,0x48,0xa8,0x7a,0xd2,0x39 } };
static GUID_ kOtherServiceClass = { 0x12345678, 0x1234, 0x1234, { 1,2,3,4,5,6,7,8 } };

/* The names the test registers (ASCII: the same in every language edition). */
static WCHAR kMachineNetworkName[] = { 'N','L','A','T','E','S','T',' ','m','a','c','h','i','n','e',' ',
                                       'n','e','t','w','o','r','k', 0 };
static WCHAR kMachineFriendlyName[] = { 'N','L','A','T','E','S','T',' ','a','l','l',' ','u','s','e','r','s', 0 };
static WCHAR kUserNetworkName[] = { 'N','L','A','T','E','S','T',' ','u','s','e','r',' ','n','e','t','w','o','r','k', 0 };
static WCHAR kUserFriendlyName[] = { 'N','L','A','T','E','S','T',' ','u','s','e','r',' ','n','a','m','e', 0 };
static WCHAR kUserFriendlyName2[] = { 'N','L','A','T','E','S','T',' ','r','e','n','a','m','e','d', 0 };
static WCHAR kConnectedFriendlyName[] = { 'N','L','A','T','E','S','T',' ','f','r','i','e','n','d','l','y', 0 };
static WCHAR kEmptyText[] = { 0 };

/*---------------------------------------------------------------------------
  Output: console + COM1 (see aesprovtest.c).
---------------------------------------------------------------------------*/
static char  g_line[512];
static DWORD g_lineLength;
static int   g_passed, g_failed;

static void FlushLine(void)
{
    static const WCHAR port[] = { 'C','O','M','1', 0 };
    HANDLE handle = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    WriteFile(GetStdHandle((DWORD)-11), g_line, g_lineLength, &written, NULL);
    for (attempt = 0; attempt < 25 && handle == INVALID_HANDLE_VALUE; attempt++) {
        handle = CreateFileW(port, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (handle == INVALID_HANDLE_VALUE) Sleep(4);
    }
    if (handle != INVALID_HANDLE_VALUE) { WriteFile(handle, g_line, g_lineLength, &written, NULL); CloseHandle(handle); }
    g_lineLength = 0;
}

static void Out(const char *text)
{
    while (*text) {
        if (g_lineLength < sizeof(g_line) - 2) g_line[g_lineLength++] = *text;
        if (*text == '\n') FlushLine();
        text++;
    }
}

static void OutDec(DWORD value)
{
    char text[12];
    int at = 11;
    text[at] = 0;
    do { text[--at] = (char)('0' + value % 10); value /= 10; } while (value);
    Out(text + at);
}

static void OutHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = digits[(value >> (28 - 4 * i)) & 15];
    text[10] = 0;
    Out(text);
}

/* A network name as ASCII, other characters as \u<hex> (names come in the
   machine's language). */
static void OutWide(const WCHAR *text)
{
    char narrow[2];
    if (text == NULL) { Out("(null)"); return; }
    narrow[1] = 0;
    Out("\"");
    for (; *text; text++) {
        if (*text >= 0x20 && *text < 0x7F) { narrow[0] = (char)*text; Out(narrow); }
        else { Out("\\u"); OutHex(*text); }
    }
    Out("\"");
}

/* "NLATEST: PASS|FAIL <check>-<detail>"; a failure shows what came back. */
static void Check(BOOL passed, const char *check, const char *detail, DWORD answered, DWORD expected)
{
    Out(passed ? "NLATEST: PASS " : "NLATEST: FAIL ");
    Out(check);
    if (detail != NULL) { Out("-"); Out(detail); }
    if (!passed) { Out(" answered="); OutDec(answered); Out(" expected="); OutDec(expected); }
    Out("\r\n");
    if (passed) g_passed++; else g_failed++;
}

/*---------------------------------------------------------------------------
  Small helpers.
---------------------------------------------------------------------------*/
static void Zero(void *memory, DWORD bytes)
{
    BYTE *at = (BYTE *)memory;
    while (bytes--) *at++ = 0;
}

static BOOL SameWide(const WCHAR *first, const WCHAR *second)
{
    if (first == NULL || second == NULL) return first == second;
    while (*first && *first == *second) { first++; second++; }
    return *first == *second;
}

static BOOL SameAnsi(const char *first, const char *second, DWORD maximum)
{
    DWORD i;
    for (i = 0; i < maximum; i++) {
        if (first[i] != second[i]) return FALSE;
        if (first[i] == 0) return TRUE;
    }
    return TRUE;
}

static void CopyWide(WCHAR *target, const WCHAR *source, DWORD characters)
{
    DWORD i;
    for (i = 0; i + 1 < characters && source[i]; i++) target[i] = source[i];
    target[i] = 0;
}

/* Bytes of a string with its terminating zero. */
static DWORD WideBytes(const WCHAR *text)
{
    DWORD length = 0;
    while (text[length]) length++;
    return (length + 1) * sizeof(WCHAR);
}

static DWORD LastError(int result)
{
    return result == 0 ? 0 : (DWORD)g_api.lastError();
}

/*---------------------------------------------------------------------------
  The networks Windows XP's NLA lists for this machine, read as its service
  reads them (UpdateAddrsFast and, for LUP_DEEP, UpdateAddrsSlow): one per
  adapter with an address, named after the adapter's DNS suffix or its
  subnet.
---------------------------------------------------------------------------*/
#define MAX_NETWORKS        8
#define CONNECTIVITY_EITHER 0xFFu      /* managed (1) or unknown (3): the domain's LDAP service decides */
typedef struct _EXPECTED_NETWORK {
    WCHAR Name[256];
    char  AdapterName[260];
    DWORD InterfaceType;              /* MIB_IFROW dwType, as IP_ADAPTER_INFO Type */
    DWORD ConnectivityType;           /* NLA_CONNECTIVITY type for LUP_DEEP */
    DWORD Internet;                   /* NLA_CONNECTIVITY internet for LUP_DEEP */
} EXPECTED_NETWORK;
static EXPECTED_NETWORK g_networks[MAX_NETWORKS];
static DWORD g_networkCount;          /* the adapters' networks */
static DWORD g_namedNetworkCount;     /* networks listed without an adapter (friendly names) */
static WCHAR g_firstListedName[256];

static BYTE g_adapterBuffer[32768];
static BYTE g_perAdapterBuffer[4096];

static BOOL ReadDomainValue(PVOID key, const WCHAR *valueName, WCHAR *name)
{
    DWORD bytes = 512, type = 0;
    if (RegQueryValueExW(key, valueName, NULL, &type, (BYTE *)name, &bytes) != 0 || bytes < 3) return FALSE;
    name[255] = 0;
    return TRUE;
}

static void SubnetName(const IP_ADAPTER_INFO_ *adapter, WCHAR *name)
{
    ULONG subnet = g_api.inet_addr(adapter->IpAddressList.IpMask) & g_api.inet_addr(adapter->IpAddressList.IpAddress);
    const char *text = g_api.inet_ntoa(subnet);
    name[0] = 0;
    if (text != NULL) MultiByteToWideChar(CP_ACP_, 0, text, -1, name, 256);
    name[255] = 0;
}

/* NLACheckAdhoc: no gateway, a link-local address, or a DNS server that is
   none (0.0.0.0) or this machine (127.0.0.1). */
static BOOL IsAdHoc(const IP_ADAPTER_INFO_ *adapter)
{
    const IP_ADDR_STRING_ *address;
    ULONG bytes = sizeof(g_perAdapterBuffer);
    if (adapter->GatewayList.IpAddress[0] == 0) return TRUE;
    for (address = &adapter->IpAddressList; address != NULL; address = address->Next) {
        ULONG value = g_api.inet_addr(address->IpAddress);
        if (value == 0 || value == 0xFFFFFFFFu) return FALSE;
        if ((value & 0xFFFFu) == 0xFEA9u) return TRUE;                  /* 169.254.x.x */
    }
    if (g_api.getPerAdapterInfo != NULL &&
        g_api.getPerAdapterInfo(adapter->Index, (IP_PER_ADAPTER_INFO_ *)g_perAdapterBuffer, &bytes) == 0) {
        const IP_ADDR_STRING_ *server;
        for (server = &((IP_PER_ADAPTER_INFO_ *)g_perAdapterBuffer)->DnsServerList; server != NULL;
             server = server->Next) {
            ULONG value = g_api.inet_addr(server->IpAddress);
            if (value == 0 || value == 0x0100007Fu) return TRUE;
        }
    }
    return FALSE;
}

static void ReadExpectedNetworks(void)
{
    static const WCHAR domainValue[] = { 'D','o','m','a','i','n', 0 };
    static const WCHAR dhcpDomainValue[] = { 'D','h','c','p','D','o','m','a','i','n', 0 };
    static const WCHAR noNetwork[] = { '0','.','0','.','0','.','0', 0 };
    static const char interfacesPath[] = "System\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces";
    ULONG size = sizeof(g_adapterBuffer);
    IP_ADAPTER_INFO_ *adapter;
    PVOID interfaces = NULL;
    BOOL internetResolves = FALSE;
    DWORD bestInterface = 0, index;

    g_networkCount = 0;
    if (g_api.getAdaptersInfo == NULL || g_api.getAdaptersInfo((IP_ADAPTER_INFO_ *)g_adapterBuffer, &size) != 0) {
        Out("NLATEST: INFO no adapter with an address\r\n");
        return;
    }
    /* NLACheckInternet: time.windows.com resolves, and Windows routes to it
       through one of the adapters. */
    if (g_api.dnsQuery != NULL && g_api.dnsRecordListFree != NULL) {
        DNS_RECORD_ *records = NULL, *record;
        if (g_api.dnsQuery("time.windows.com", DNS_TYPE_A_, DNS_QUERY_BYPASS_CACHE_, NULL, &records, NULL) == 0 &&
            records != NULL) {
            for (record = records; record != NULL; record = record->pNext)
                if ((record->Flags & 3) == DNS_SECTION_ANSWER_ && record->wType == DNS_TYPE_A_) break;
            if (record != NULL && g_api.getBestInterface != NULL &&
                g_api.getBestInterface(record->IpAddress, &bestInterface) == 0)
                internetResolves = TRUE;
            g_api.dnsRecordListFree(records, 1);
        }
    }
    RegOpenKeyExA(HKEY_LOCAL_MACHINE_, interfacesPath, 0, KEY_READ_, &interfaces);
    for (adapter = (IP_ADAPTER_INFO_ *)g_adapterBuffer; adapter != NULL && g_networkCount < MAX_NETWORKS;
         adapter = adapter->Next) {
        EXPECTED_NETWORK *network = &g_networks[g_networkCount];
        PVOID key = NULL;
        DWORD i;
        if (SameAnsi(adapter->IpAddressList.IpAddress, "0.0.0.0", 8) || interfaces == NULL) continue;
        Zero(network, sizeof(*network));
        RegOpenKeyExA(interfaces, adapter->AdapterName, 0, KEY_READ_, &key);
        if (key == NULL || (!ReadDomainValue(key, domainValue, network->Name) &&
                            !ReadDomainValue(key, dhcpDomainValue, network->Name)))
            SubnetName(adapter, network->Name);
        if (key != NULL) RegCloseKey(key);
        if (SameWide(network->Name, noNetwork)) continue;
        for (i = 0; i < 259 && adapter->AdapterName[i]; i++) network->AdapterName[i] = adapter->AdapterName[i];
        network->InterfaceType = adapter->Type;
        if (IsAdHoc(adapter)) network->ConnectivityType = 0;                  /* NLA_NETWORK_AD_HOC */
        else if (adapter->HaveWins) network->ConnectivityType = 1;            /* NLA_NETWORK_MANAGED */
        else network->ConnectivityType = CONNECTIVITY_EITHER;
        /* NLA_INTERNET_NO for all when the name does not resolve; YES for
           the network Windows routes through, UNKNOWN for the others. */
        network->Internet = !internetResolves ? 1 : (bestInterface == adapter->Index ? 2 : 0);
        g_networkCount++;
    }
    if (interfaces != NULL) RegCloseKey(interfaces);
    for (index = 0; index < g_networkCount; index++) {
        Out("NLATEST: INFO expected network "); OutWide(g_networks[index].Name); Out(" adapter ");
        Out(g_networks[index].AdapterName); Out(" connectivity="); OutDec(g_networks[index].ConnectivityType);
        Out(" internet="); OutDec(g_networks[index].Internet); Out("\r\n");
    }
    if (g_networkCount == 0) Out("NLATEST: INFO no adapter with an address\r\n");
}

/*---------------------------------------------------------------------------
  Friendly names in the registry (to leave the user's own alone).
---------------------------------------------------------------------------*/
static BOOL FriendlyNameExists(PVOID root, const WCHAR *networkName)
{
    PVOID key = NULL;
    BYTE data[512];
    DWORD bytes = sizeof(data), type = 0;
    BOOL exists = FALSE;
    if (RegOpenKeyExA(root, kFriendlyNamesKey, 0, KEY_READ_, &key) != 0) return FALSE;
    exists = RegQueryValueExW(key, networkName, NULL, &type, data, &bytes) == 0;
    RegCloseKey(key);
    return exists;
}

/*---------------------------------------------------------------------------
  Lookups.
---------------------------------------------------------------------------*/
static BYTE g_result[65536];

static DWORD Begin(DWORD querySize, GUID_ *serviceClass, WCHAR *instanceName, DWORD protocolCount,
                   AFPROTOCOLS_ *protocols, DWORD flags, HANDLE *lookup)
{
    WSAQUERYSETW_ query;
    Zero(&query, sizeof(query));
    query.dwSize = querySize;
    query.dwNameSpace = NS_NLA_;
    query.lpServiceClassId = serviceClass;
    query.lpszServiceInstanceName = instanceName;
    query.dwNumberOfProtocols = protocolCount;
    query.lpafpProtocols = protocols;
    *lookup = NULL;
    return LastError(g_api.begin(&query, flags, lookup));
}

static DWORD Next(HANDLE lookup, DWORD flags, DWORD *length)
{
    WSAQUERYSETW_ *set = (WSAQUERYSETW_ *)g_result;
    if (*length >= sizeof(WSAQUERYSETW_)) { Zero(set, sizeof(*set)); set->dwSize = sizeof(WSAQUERYSETW_); }
    return LastError(g_api.next(lookup, flags, length, set));
}

static DWORD SetService(WCHAR *name, WCHAR *comment, int operation, DWORD flags)
{
    WSAQUERYSETW_ query;
    Zero(&query, sizeof(query));
    query.dwSize = sizeof(query);
    query.dwNameSpace = NS_NLA_;
    query.lpServiceClassId = &kNlaServiceClass;
    query.lpszServiceInstanceName = name;
    query.lpszComment = comment;
    return LastError(g_api.setService(&query, operation, flags));
}

/* The blob chain's blob of a type, or NULL. */
static const DWORD *FindBlob(const BLOB_ *blob, DWORD type)
{
    DWORD offset = 0, guard;
    if (blob == NULL || blob->pBlobData == NULL) return NULL;
    for (guard = 0; guard < 16 && offset + 12 <= blob->cbSize; guard++) {
        const DWORD *header = (const DWORD *)(blob->pBlobData + offset);
        if (header[0] == type) return header;
        if (header[2] == 0) return NULL;
        offset += header[2];
    }
    return NULL;
}

/* A lookup that has listed everything, ready for a notification. */
static HANDLE ListedLookup(void)
{
    HANDLE lookup;
    DWORD length, guard;
    if (Begin(sizeof(WSAQUERYSETW_), NULL, NULL, 0, NULL, LUP_RETURN_ALL_, &lookup) != 0) return NULL;
    for (guard = 0; guard < 64; guard++) {
        length = sizeof(g_result);
        if (Next(lookup, 0, &length) != 0) break;
    }
    return lookup;
}

/* Ask for a notification by event on a lookup. */
static DWORD RequestEventNotification(HANDLE lookup, HANDLE event, WSAOVERLAPPED_ *overlapped)
{
    WSACOMPLETION_ completion;
    DWORD bytes = 0;
    ResetEvent(event);
    Zero(overlapped, sizeof(*overlapped));
    overlapped->hEvent = event;
    completion.Type = NSP_NOTIFY_EVENT_;
    completion.Parameters.Event.lpOverlapped = overlapped;
    return LastError(g_api.ioctl(lookup, SIO_NSP_NOTIFY_CHANGE_, NULL, 0, NULL, 0, &bytes, &completion));
}

/* The service updates its data in the background: allow it time. */
static BOOL Notified(HANDLE event, const WSAOVERLAPPED_ *overlapped)
{
    return WaitForSingleObject(event, 15000) == WAIT_OBJECT_0_ && overlapped->Internal == 0;
}

static void OutResult(const char *what, DWORD error)
{
    const WSAQUERYSETW_ *set = (const WSAQUERYSETW_ *)g_result;
    Out("NLATEST: INFO "); Out(what);
    if (error != 0) { Out(" error="); OutDec(error); Out("\r\n"); return; }
    Out(" "); OutWide(set->lpszServiceInstanceName); Out(" comment="); OutWide(set->lpszComment);
    Out(" flags="); OutHex(set->dwOutputFlags); Out(" size="); OutDec(set->dwSize);
    Out(" blob="); OutDec(set->lpBlob ? set->lpBlob->cbSize : 0); Out("\r\n");
}

/*===========================================================================
  The checks.
===========================================================================*/
static void CheckArguments(void)
{
    AFPROTOCOLS_ inet6Tcp = { AF_INET6_, IPPROTO_TCP_ };
    AFPROTOCOLS_ inetTcp = { AF_INET_, IPPROTO_TCP_ };
    WCHAR instance[] = { 'x', 0 };
    HANDLE lookup;
    DWORD error, length;

    error = Begin(sizeof(WSAQUERYSETW_) - 4, NULL, NULL, 0, NULL, LUP_RETURN_ALL_, &lookup);
    Check(error == WSAEINVAL_, "begin", "query-too-small", error, WSAEINVAL_);
    if (error == 0) g_api.end(lookup);
    error = Begin(sizeof(WSAQUERYSETW_), &kOtherServiceClass, NULL, 0, NULL, LUP_RETURN_ALL_, &lookup);
    Check(error == WSASERVICE_NOT_FOUND_, "begin", "other-service-class", error, WSASERVICE_NOT_FOUND_);
    if (error == 0) g_api.end(lookup);
    error = Begin(sizeof(WSAQUERYSETW_), &kNlaServiceClass, NULL, 0, NULL, LUP_RETURN_ALL_, &lookup);
    Check(error == 0, "begin", "nla-service-class", error, 0);
    if (error == 0) g_api.end(lookup);
    error = Begin(sizeof(WSAQUERYSETW_), NULL, NULL, 0, NULL, LUP_RETURN_TYPE_ | LUP_RETURN_NAME_, &lookup);
    Check(error == WSAEINVAL_, "begin", "return-type", error, WSAEINVAL_);
    if (error == 0) g_api.end(lookup);
    error = Begin(sizeof(WSAQUERYSETW_), NULL, NULL, 0, NULL, LUP_RETURN_ADDR_ | LUP_RETURN_NAME_, &lookup);
    Check(error == WSAEINVAL_, "begin", "return-addr", error, WSAEINVAL_);
    if (error == 0) g_api.end(lookup);
    error = Begin(sizeof(WSAQUERYSETW_), NULL, NULL, 0, NULL, LUP_CONTAINERS_ | LUP_RETURN_ALL_, &lookup);
    Check(error == WSANO_DATA_, "begin", "containers", error, WSANO_DATA_);
    if (error == 0) g_api.end(lookup);
    error = Begin(sizeof(WSAQUERYSETW_), NULL, NULL, 0, NULL, LUP_FLUSHPREVIOUS_ | LUP_RETURN_ALL_, &lookup);
    Check(error == WSAEINVAL_, "begin", "flushprevious", error, WSAEINVAL_);
    if (error == 0) g_api.end(lookup);
    error = Begin(sizeof(WSAQUERYSETW_), NULL, instance, 0, NULL, LUP_RETURN_BLOB_, &lookup);
    Check(error == WSAEINVAL_, "begin", "instance-without-names", error, WSAEINVAL_);
    if (error == 0) g_api.end(lookup);
    /* A lookup for a name that finds nothing makes ws2_32 try RAS AutoDial
       with the query; rasadhlp.dll's WSAttemptAutodialName reads the service
       class GUID without checking it (Windows 2000 and XP alike), so a
       program that looks for a name gives the class. */
    error = Begin(sizeof(WSAQUERYSETW_), &kNlaServiceClass, instance, 0, NULL, LUP_RETURN_NAME_, &lookup);
    Check(error == 0, "begin", "instance-with-names", error, 0);
    if (error == 0) {
        length = sizeof(g_result);
        error = Next(lookup, 0, &length);
        Check(error == WSA_E_NO_MORE_, "next", "instance-not-a-network", error, WSA_E_NO_MORE_);
        g_api.end(lookup);
    }
    error = Begin(sizeof(WSAQUERYSETW_), NULL, NULL, 0, &inetTcp, LUP_RETURN_ALL_, &lookup);
    Check(error == WSAEINVAL_, "begin", "protocols-counted-none", error, WSAEINVAL_);
    if (error == 0) g_api.end(lookup);
    error = Begin(sizeof(WSAQUERYSETW_), NULL, NULL, 1, &inet6Tcp, LUP_RETURN_ALL_, &lookup);
    Check(error == WSAEINVAL_, "begin", "protocol-inet6", error, WSAEINVAL_);
    if (error == 0) g_api.end(lookup);
    error = Begin(sizeof(WSAQUERYSETW_), NULL, NULL, 1, &inetTcp, LUP_RETURN_ALL_, &lookup);
    Check(error == 0, "begin", "protocol-inet-tcp", error, 0);
    if (error == 0) g_api.end(lookup);
    error = Begin(sizeof(WSAQUERYSETW_), NULL, NULL, 0, NULL, 0x10000 | LUP_RETURN_ALL_, &lookup);
    Check(error == 0, "begin", "unknown-high-flag", error, 0);
    if (error == 0) g_api.end(lookup);

    /* Next and End on the handle. */
    error = Begin(sizeof(WSAQUERYSETW_), NULL, NULL, 0, NULL, LUP_RETURN_ALL_, &lookup);
    Check(error == 0, "begin", "plain", error, 0);
    if (error == 0) {
        error = LastError(g_api.next(lookup, LUP_RETURN_ALL_, NULL, (WSAQUERYSETW_ *)g_result));
        Check(error == WSAEFAULT_, "next", "null-length", error, WSAEFAULT_);
        length = sizeof(g_result);
        error = Next(lookup, LUP_DEEP_, &length);
        Check(error == WSAEINVAL_, "next", "deep-flag", error, WSAEINVAL_);
        error = LastError(g_api.end(lookup));
        Check(error == 0, "end", "first", error, 0);
        error = LastError(g_api.end(lookup));
        Check(error == WSA_INVALID_HANDLE_, "end", "second", error, WSA_INVALID_HANDLE_);
    }
}

/* Every network, as Windows XP lists it: the adapters' networks first, in
   adapter order, then the networks known only by a friendly name. */
static void CheckListing(BOOL deep)
{
    const char *detail = deep ? "deep" : "plain";
    HANDLE lookup;
    DWORD error, index, adapterNetworks = 0, namedNetworks = 0;

    error = Begin(sizeof(WSAQUERYSETW_), NULL, NULL, 0, NULL, (deep ? LUP_DEEP_ : 0) | LUP_RETURN_ALL_, &lookup);
    Check(error == 0, "list-begin", detail, error, 0);
    if (error != 0) return;
    if (!deep) g_firstListedName[0] = 0;
    for (index = 0; index < 64; index++) {
        WSAQUERYSETW_ *set = (WSAQUERYSETW_ *)g_result;
        const EXPECTED_NETWORK *expected;
        DWORD length = sizeof(g_result), blobBytes, wantSize;
        const DWORD *interfaceBlob, *connectivity;
        error = Next(lookup, LUP_RETURN_ALL_, &length);
        if (error != 0) break;
        Out("NLATEST: INFO "); Out(detail); Out(" network "); OutWide(set->lpszServiceInstanceName);
        Out(" comment="); OutWide(set->lpszComment); Out(" flags="); OutHex(set->dwOutputFlags);
        Out(" size="); OutDec(set->dwSize); Out(" length="); OutDec(length);
        Out(" blob="); OutDec(set->lpBlob ? set->lpBlob->cbSize : 0); Out("\r\n");
        if (!deep && index == 0 && set->lpszServiceInstanceName != NULL)
            CopyWide(g_firstListedName, set->lpszServiceInstanceName, 256);
        Check(set->dwOutputFlags == RESULT_IS_ADDED_, "list-flags", detail, set->dwOutputFlags, RESULT_IS_ADDED_);
        interfaceBlob = FindBlob(set->lpBlob, NLA_INTERFACE_);
        if (interfaceBlob == NULL) {
            /* A network known by its friendly name only: no blob, after the
               adapters' networks. */
            namedNetworks++;
            Check(set->lpBlob == NULL && set->lpszServiceInstanceName != NULL && set->lpszComment != NULL &&
                  set->dwSize == sizeof(WSAQUERYSETW_) + WideBytes(set->lpszServiceInstanceName) +
                                 WideBytes(set->lpszComment) + BLOB_ROOM_,
                  "list-named-network", detail, set->dwSize, 0);
            continue;
        }
        Check(namedNetworks == 0, "list-adapters-first", detail, namedNetworks, 0);
        if (adapterNetworks >= g_networkCount) {
            Check(FALSE, "list-unexpected-network", detail, adapterNetworks + 1, g_networkCount);
            continue;
        }
        expected = &g_networks[adapterNetworks++];
        Check(SameWide(set->lpszServiceInstanceName, expected->Name), "list-name", detail, 0, 0);
        Check(set->lpszComment == NULL, "list-no-comment", detail, 0, 0);
        blobBytes = deep ? NLA_INTERFACE_BYTES_ + NLA_CONNECTIVITY_BYTES_ : NLA_INTERFACE_BYTES_;
        wantSize = sizeof(WSAQUERYSETW_) + WideBytes(expected->Name) + blobBytes + BLOB_ROOM_;
        Check(set->dwSize == wantSize && length == wantSize, "list-size", detail, set->dwSize, wantSize);
        Check(set->lpBlob != NULL && set->lpBlob->cbSize == blobBytes, "list-blob-size", detail,
              set->lpBlob ? set->lpBlob->cbSize : 0, blobBytes);
        Check(interfaceBlob[1] == NLA_INTERFACE_BYTES_ && interfaceBlob[3] == expected->InterfaceType &&
              SameAnsi((const char *)(interfaceBlob + 5), expected->AdapterName, 260),
              "list-interface-blob", detail, interfaceBlob[3], expected->InterfaceType);
        Out("NLATEST: INFO interface type="); OutDec(interfaceBlob[3]); Out(" speed="); OutDec(interfaceBlob[4]);
        Out("\r\n");
        connectivity = FindBlob(set->lpBlob, NLA_CONNECTIVITY_);
        if (deep) {
            DWORD type = connectivity ? connectivity[3] : 99;
            Check(connectivity != NULL && connectivity[1] == NLA_CONNECTIVITY_BYTES_ &&
                  (expected->ConnectivityType == CONNECTIVITY_EITHER ? (type == 1 || type == 3)
                                                                     : type == expected->ConnectivityType),
                  "list-connectivity", detail, type, expected->ConnectivityType);
            Check(connectivity != NULL && connectivity[4] == expected->Internet, "list-internet", detail,
                  connectivity ? connectivity[4] : 99, expected->Internet);
        } else {
            Check(connectivity == NULL, "list-no-connectivity", detail, 0, 0);
        }
    }
    Check(error == WSA_E_NO_MORE_, "list-end", detail, error, WSA_E_NO_MORE_);
    Check(adapterNetworks == g_networkCount, "list-count", detail, adapterNetworks, g_networkCount);
    if (!deep) g_namedNetworkCount = namedNetworks;
    g_api.end(lookup);
}

/* Chromium's question: is there any network? (net::NetworkChangeNotifierWin) */
static void CheckChromiumQuestion(void)
{
    char buffer[sizeof(WSAQUERYSETW_) + 256];
    DWORD length = sizeof(buffer), error;
    HANDLE lookup;
    WSAQUERYSETW_ *set = (WSAQUERYSETW_ *)buffer;

    error = Begin(sizeof(WSAQUERYSETW_), NULL, NULL, 0, NULL, LUP_RETURN_ALL_, &lookup);
    Check(error == 0, "chromium", "begin", error, 0);
    if (error != 0) return;
    Zero(buffer, sizeof(buffer));
    set->dwSize = sizeof(WSAQUERYSETW_);
    error = LastError(g_api.next(lookup, LUP_RETURN_NAME_, &length, set));
    if (g_networkCount + g_namedNetworkCount == 0) {
        Check(error == WSA_E_NO_MORE_, "chromium", "no-network", error, WSA_E_NO_MORE_);
    } else {
        Check(error == 0 && SameWide(set->lpszServiceInstanceName, g_firstListedName), "chromium", "network",
              error, 0);
        Check(error == 0 && length == sizeof(WSAQUERYSETW_) + WideBytes(g_firstListedName), "chromium",
              "name-size", length, sizeof(WSAQUERYSETW_) + WideBytes(g_firstListedName));
    }
    error = LastError(g_api.end(lookup));
    Check(error == 0, "chromium", "end", error, 0);
}

/* The parts asked for, and a buffer that is too small. */
static void CheckPartsAndBuffer(void)
{
    WSAQUERYSETW_ *set = (WSAQUERYSETW_ *)g_result;
    HANDLE lookup;
    DWORD error, length, nameBytes, fullSize;

    if (g_networkCount == 0) {
        /* No adapter network to take apart; with no friendly names either,
           a comment-only listing still ends at once. */
        if (g_namedNetworkCount != 0) return;
        error = Begin(sizeof(WSAQUERYSETW_), NULL, NULL, 0, NULL, LUP_RETURN_COMMENT_, &lookup);
        Check(error == 0, "parts", "comment-only-begin", error, 0);
        if (error == 0) {
            length = sizeof(g_result);
            error = Next(lookup, 0, &length);
            Check(error == WSA_E_NO_MORE_, "parts", "comment-only", error, WSA_E_NO_MORE_);
            g_api.end(lookup);
        }
        return;
    }
    nameBytes = WideBytes(g_networks[0].Name);
    fullSize = sizeof(WSAQUERYSETW_) + nameBytes + NLA_INTERFACE_BYTES_ + BLOB_ROOM_;

    error = Begin(sizeof(WSAQUERYSETW_), NULL, NULL, 0, NULL, LUP_RETURN_NAME_, &lookup);
    if (error == 0) {
        length = sizeof(g_result);
        error = Next(lookup, 0, &length);
        Check(error == 0 && set->dwSize == sizeof(WSAQUERYSETW_) + nameBytes && set->lpBlob == NULL &&
              set->lpszComment == NULL && SameWide(set->lpszServiceInstanceName, g_networks[0].Name),
              "parts", "name-only", error ? error : set->dwSize, sizeof(WSAQUERYSETW_) + nameBytes);
        g_api.end(lookup);
    }
    error = Begin(sizeof(WSAQUERYSETW_), NULL, NULL, 0, NULL, LUP_RETURN_BLOB_, &lookup);
    if (error == 0) {
        length = sizeof(g_result);
        error = Next(lookup, 0, &length);
        Check(error == 0 && set->lpszServiceInstanceName == NULL && set->lpBlob != NULL &&
              set->lpBlob->cbSize == NLA_INTERFACE_BYTES_ &&
              set->dwSize == sizeof(WSAQUERYSETW_) + NLA_INTERFACE_BYTES_ + BLOB_ROOM_,
              "parts", "blob-only", error ? error : set->dwSize,
              sizeof(WSAQUERYSETW_) + NLA_INTERFACE_BYTES_ + BLOB_ROOM_);
        g_api.end(lookup);
    }
    if (g_namedNetworkCount == 0) {
        error = Begin(sizeof(WSAQUERYSETW_), NULL, NULL, 0, NULL, LUP_RETURN_COMMENT_, &lookup);
        if (error == 0) {
            length = sizeof(g_result);
            error = Next(lookup, 0, &length);
            Check(error == WSA_E_NO_MORE_, "parts", "comment-only", error, WSA_E_NO_MORE_);
            g_api.end(lookup);
        }
    }
    /* A network asked for by name (with the class: see CheckArguments). */
    error = Begin(sizeof(WSAQUERYSETW_), &kNlaServiceClass, g_networks[0].Name, 0, NULL, LUP_RETURN_ALL_, &lookup);
    Check(error == 0, "parts", "by-name-begin", error, 0);
    if (error == 0) {
        length = sizeof(g_result);
        error = Next(lookup, 0, &length);
        Check(error == 0 && SameWide(set->lpszServiceInstanceName, g_networks[0].Name), "parts", "by-name", error, 0);
        length = sizeof(g_result);
        error = Next(lookup, 0, &length);
        Check(error == WSA_E_NO_MORE_, "parts", "by-name-only", error, WSA_E_NO_MORE_);
        g_api.end(lookup);
    }
    /* Asking for the name only in Next, of an all-parts lookup. */
    error = Begin(sizeof(WSAQUERYSETW_), NULL, NULL, 0, NULL, LUP_RETURN_ALL_, &lookup);
    if (error == 0) {
        length = sizeof(g_result);
        error = Next(lookup, LUP_RETURN_NAME_, &length);
        Check(error == 0 && length == sizeof(WSAQUERYSETW_) + nameBytes && set->lpBlob == NULL, "parts",
              "next-name-only", error ? error : length, sizeof(WSAQUERYSETW_) + nameBytes);
        g_api.end(lookup);
    }
    /* A buffer of the structure only: WSAEFAULT with the size; the network
       is the next one again. */
    error = Begin(sizeof(WSAQUERYSETW_), NULL, NULL, 0, NULL, LUP_RETURN_ALL_, &lookup);
    if (error == 0) {
        length = sizeof(WSAQUERYSETW_);
        error = Next(lookup, LUP_RETURN_ALL_, &length);
        Check(error == WSAEFAULT_, "buffer", "too-small", error, WSAEFAULT_);
        Check(length == fullSize, "buffer", "size-needed", length, fullSize);
        length = sizeof(g_result);
        error = Next(lookup, LUP_RETURN_ALL_, &length);
        Check(error == 0 && SameWide(set->lpszServiceInstanceName, g_networks[0].Name), "buffer", "kept", error, 0);
        g_api.end(lookup);
    }
}

/*---------------------------------------------------------------------------
  Notifications.
---------------------------------------------------------------------------*/
static DWORD g_apcError, g_apcCalls;
static WSAOVERLAPPED_ *g_apcOverlapped;

static VOID WINAPI ApcRoutine(DWORD error, DWORD transferred, WSAOVERLAPPED_ *overlapped, DWORD flags)
{
    (void)transferred; (void)flags;
    g_apcError = error;
    g_apcOverlapped = overlapped;
    g_apcCalls++;
}

static void CheckNotifications(void)
{
    WSAOVERLAPPED_ overlapped, second;
    WSACOMPLETION_ completion, secondCompletion;
    HANDLE lookup, event, secondEvent, port;
    DWORD bytes = 0, error, wait;
    int rc;

    /* An event: pending until something changes; a second request on the
       same lookup is refused; End cancels it. */
    lookup = ListedLookup();
    event = CreateEventW(NULL, TRUE, FALSE, NULL);
    secondEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    Zero(&overlapped, sizeof(overlapped));
    overlapped.hEvent = event;
    completion.Type = NSP_NOTIFY_EVENT_;
    completion.Parameters.Event.lpOverlapped = &overlapped;
    rc = g_api.ioctl(lookup, SIO_NSP_NOTIFY_CHANGE_, NULL, 0, NULL, 0, &bytes, &completion);
    error = LastError(rc);
    Check(rc == -1 && error == WSA_IO_PENDING_, "notify", "event-pending", error, WSA_IO_PENDING_);
    Check(overlapped.Internal == STATUS_PENDING_, "notify", "event-status-pending", (DWORD)overlapped.Internal,
          STATUS_PENDING_);
    wait = WaitForSingleObject(event, 1000);
    Check(wait == WAIT_TIMEOUT_, "notify", "event-not-set", wait, WAIT_TIMEOUT_);
    Zero(&second, sizeof(second));
    second.hEvent = secondEvent;
    secondCompletion.Type = NSP_NOTIFY_EVENT_;
    secondCompletion.Parameters.Event.lpOverlapped = &second;
    rc = g_api.ioctl(lookup, SIO_NSP_NOTIFY_CHANGE_, NULL, 0, NULL, 0, &bytes, &secondCompletion);
    error = LastError(rc);
    Check(rc == -1 && error == WSAEALREADY_, "notify", "second-refused", error, WSAEALREADY_);
    secondCompletion.Type = NSP_NOTIFY_IMMEDIATELY_;
    rc = g_api.ioctl(lookup, SIO_NSP_NOTIFY_CHANGE_, NULL, 0, NULL, 0, &bytes, &secondCompletion);
    error = LastError(rc);
    Check(rc == -1 && error == WSAEWOULDBLOCK_, "notify", "immediately-no-change", error, WSAEWOULDBLOCK_);
    rc = g_api.ioctl(lookup, 0x12345678, NULL, 0, NULL, 0, &bytes, &completion);
    error = LastError(rc);
    Check(rc == -1 && error == WSAEOPNOTSUPP_, "notify", "other-code", error, WSAEOPNOTSUPP_);
    error = LastError(g_api.end(lookup));
    Check(error == 0, "notify", "end", error, 0);
    wait = WaitForSingleObject(event, 5000);
    Check(wait == WAIT_OBJECT_0_, "notify", "event-cancelled-by-end", wait, WAIT_OBJECT_0_);
    Check(overlapped.Internal == STATUS_CANCELLED_, "notify", "event-status-cancelled", (DWORD)overlapped.Internal,
          STATUS_CANCELLED_);
    rc = g_api.ioctl(NULL, SIO_NSP_NOTIFY_CHANGE_, NULL, 0, NULL, 0, &bytes, &completion);
    error = LastError(rc);
    Check(rc == -1 && error == WSA_INVALID_HANDLE_, "notify", "null-handle", error, WSA_INVALID_HANDLE_);
    CloseHandle(event);
    CloseHandle(secondEvent);

    /* An APC, run when the thread waits alertably. */
    lookup = ListedLookup();
    Zero(&overlapped, sizeof(overlapped));
    completion.Type = NSP_NOTIFY_APC_;
    completion.Parameters.Apc.lpOverlapped = &overlapped;
    completion.Parameters.Apc.lpfnCompletionProc = ApcRoutine;
    g_apcCalls = 0;
    rc = g_api.ioctl(lookup, SIO_NSP_NOTIFY_CHANGE_, NULL, 0, NULL, 0, &bytes, &completion);
    error = LastError(rc);
    Check(rc == -1 && error == WSA_IO_PENDING_, "notify", "apc-pending", error, WSA_IO_PENDING_);
    SleepEx(500, TRUE);
    Check(g_apcCalls == 0, "notify", "apc-not-run", g_apcCalls, 0);
    g_api.end(lookup);
    {
        DWORD started = GetTickCount();
        while (g_apcCalls == 0 && GetTickCount() - started < 5000) SleepEx(100, TRUE);
    }
    Check(g_apcCalls == 1 && g_apcError == ERROR_OPERATION_ABORTED_ && g_apcOverlapped == &overlapped, "notify",
          "apc-cancelled-by-end", g_apcCalls == 1 ? g_apcError : g_apcCalls, ERROR_OPERATION_ABORTED_);

    /* A completion port packet. */
    port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    lookup = ListedLookup();
    Zero(&overlapped, sizeof(overlapped));
    completion.Type = NSP_NOTIFY_PORT_;
    completion.Parameters.Port.lpOverlapped = &overlapped;
    completion.Parameters.Port.hPort = port;
    completion.Parameters.Port.Key = 0x4E4C41;
    rc = g_api.ioctl(lookup, SIO_NSP_NOTIFY_CHANGE_, NULL, 0, NULL, 0, &bytes, &completion);
    error = LastError(rc);
    Check(rc == -1 && error == WSA_IO_PENDING_, "notify", "port-pending", error, WSA_IO_PENDING_);
    g_api.end(lookup);
    {
        DWORD transferred = 1;
        ULONG_PTR key = 0;
        PVOID packet = NULL;
        BOOL dequeued = GetQueuedCompletionStatus(port, &transferred, &key, &packet, 5000);
        DWORD lastError = dequeued ? 0 : GetLastError();
        Check(!dequeued && packet == &overlapped && key == 0x4E4C41 && lastError == ERROR_OPERATION_ABORTED_,
              "notify", "port-cancelled-by-end", lastError, ERROR_OPERATION_ABORTED_);
    }
    CloseHandle(port);

    /* A window message (to a message-only window). */
    {
        static const WCHAR staticClass[] = { 'S','T','A','T','I','C', 0 };
        PVOID window = CreateWindowExW(0, staticClass, staticClass, 0, 0, 0, 0, 0, HWND_MESSAGE_, NULL, NULL, NULL);
        MSG_ message;
        BOOL received = FALSE;
        DWORD started;
        lookup = ListedLookup();
        completion.Type = NSP_NOTIFY_HWND_;
        completion.Parameters.WindowMessage.hWnd = window;
        completion.Parameters.WindowMessage.uMsg = WM_APP_ + 0x4C;
        completion.Parameters.WindowMessage.context = 0x1234;
        rc = g_api.ioctl(lookup, SIO_NSP_NOTIFY_CHANGE_, NULL, 0, NULL, 0, &bytes, &completion);
        error = LastError(rc);
        Check(rc == -1 && error == WSA_IO_PENDING_, "notify", "window-pending", error, WSA_IO_PENDING_);
        g_api.end(lookup);
        started = GetTickCount();
        Zero(&message, sizeof(message));
        while (!received && GetTickCount() - started < 5000) {
            if (PeekMessageW(&message, window, WM_APP_ + 0x4C, WM_APP_ + 0x4C, PM_REMOVE_)) received = TRUE;
            else Sleep(50);
        }
        Check(received && message.wParam == 0x1234 && (DWORD)message.lParam == ERROR_OPERATION_ABORTED_, "notify",
              "window-cancelled-by-end", received ? (DWORD)message.lParam : 0, ERROR_OPERATION_ABORTED_);
        if (window != NULL) DestroyWindow(window);
    }
}

/*---------------------------------------------------------------------------
  Friendly names and changes, through the service.
---------------------------------------------------------------------------*/
static void CheckSetServiceArguments(void)
{
    WSAQUERYSETW_ query;
    BLOB_ blob = { 0, NULL };
    DWORD error;

    error = SetService(kUserNetworkName, kUserFriendlyName, RNRSERVICE_DEREGISTER_, NLA_FRIENDLY_NAME_);
    Check(error == WSAEINVAL_, "setservice", "deregister", error, WSAEINVAL_);
    error = SetService(kEmptyText, kUserFriendlyName, RNRSERVICE_REGISTER_, NLA_FRIENDLY_NAME_);
    Check(error == WSAEINVAL_, "setservice", "empty-name", error, WSAEINVAL_);
    error = SetService(kUserNetworkName, NULL, RNRSERVICE_REGISTER_, NLA_FRIENDLY_NAME_);
    Check(error == WSAEINVAL_, "setservice", "friendly-without-comment", error, WSAEINVAL_);
    error = SetService(kUserNetworkName, kEmptyText, RNRSERVICE_REGISTER_, NLA_FRIENDLY_NAME_);
    Check(error == WSAEINVAL_, "setservice", "friendly-empty", error, WSAEINVAL_);
    error = SetService(kUserNetworkName, kUserFriendlyName, RNRSERVICE_DELETE_, NLA_FRIENDLY_NAME_);
    Check(error == WSAEINVAL_, "setservice", "delete-friendly-only", error, WSAEINVAL_);
    Zero(&query, sizeof(query));
    query.dwSize = sizeof(query);
    query.dwNameSpace = NS_NLA_;
    query.lpServiceClassId = &kNlaServiceClass;
    query.lpszServiceInstanceName = kUserNetworkName;
    query.lpBlob = &blob;
    error = LastError(g_api.setService(&query, RNRSERVICE_REGISTER_, 0));
    Check(error == WSAEINVAL_, "setservice", "with-blob", error, WSAEINVAL_);
    Check(!FriendlyNameExists(HKEY_CURRENT_USER_, kUserNetworkName), "setservice", "nothing-written", 1, 0);
}

/* An all-users friendly name for a network that is not connected. */
static void CheckMachineNameChanges(void)
{
    WSAQUERYSETW_ *set = (WSAQUERYSETW_ *)g_result;
    WSAOVERLAPPED_ overlapped;
    HANDLE lookup, event;
    DWORD error, length, wantSize;

    event = CreateEventW(NULL, TRUE, FALSE, NULL);
    lookup = ListedLookup();
    error = RequestEventNotification(lookup, event, &overlapped);
    Check(error == WSA_IO_PENDING_, "machine-name", "pending", error, WSA_IO_PENDING_);

    error = SetService(kMachineNetworkName, kMachineFriendlyName, RNRSERVICE_REGISTER_,
                       NLA_ALLUSERS_NETWORK_ | NLA_FRIENDLY_NAME_);
    Check(error == 0, "machine-name", "register", error, 0);
    Check(FriendlyNameExists(HKEY_LOCAL_MACHINE_, kMachineNetworkName), "machine-name", "written", 0, 1);
    Check(Notified(event, &overlapped), "machine-name", "notified", (DWORD)overlapped.Internal, 0);
    length = sizeof(g_result);
    error = Next(lookup, 0, &length);
    OutResult("machine-name added", error);
    wantSize = sizeof(WSAQUERYSETW_) + WideBytes(kMachineNetworkName) + WideBytes(kMachineFriendlyName) + BLOB_ROOM_;
    Check(error == 0 && SameWide(set->lpszServiceInstanceName, kMachineNetworkName) &&
          SameWide(set->lpszComment, kMachineFriendlyName) && set->lpBlob == NULL &&
          set->dwOutputFlags == RESULT_IS_ADDED_, "machine-name", "added", error ? error : set->dwOutputFlags,
          RESULT_IS_ADDED_);
    Check(error == 0 && set->dwSize == wantSize, "machine-name", "added-size", set->dwSize, wantSize);
    length = sizeof(g_result);
    error = Next(lookup, 0, &length);
    Check(error == WSA_E_NO_MORE_, "machine-name", "added-only", error, WSA_E_NO_MORE_);

    /* A new lookup lists it after the adapters' networks. */
    {
        HANDLE listing;
        DWORD count = 0, guard;
        BOOL last = FALSE;
        if (Begin(sizeof(WSAQUERYSETW_), NULL, NULL, 0, NULL, LUP_RETURN_ALL_, &listing) == 0) {
            for (guard = 0; guard < 64; guard++) {
                length = sizeof(g_result);
                if (Next(listing, 0, &length) != 0) break;
                count++;
                last = SameWide(set->lpszServiceInstanceName, kMachineNetworkName);
            }
            g_api.end(listing);
        }
        Check(count == g_networkCount + g_namedNetworkCount + 1 && last, "machine-name", "listed-last", count,
              g_networkCount + g_namedNetworkCount + 1);
    }

    /* The name goes: deleted. */
    error = RequestEventNotification(lookup, event, &overlapped);
    Check(error == WSA_IO_PENDING_, "machine-name", "pending-again", error, WSA_IO_PENDING_);
    error = SetService(kMachineNetworkName, NULL, RNRSERVICE_DELETE_, NLA_ALLUSERS_NETWORK_);
    Check(error == 0, "machine-name", "delete", error, 0);
    Check(!FriendlyNameExists(HKEY_LOCAL_MACHINE_, kMachineNetworkName), "machine-name", "removed", 1, 0);
    Check(Notified(event, &overlapped), "machine-name", "notified-again", (DWORD)overlapped.Internal, 0);
    length = sizeof(g_result);
    error = Next(lookup, 0, &length);
    OutResult("machine-name deleted", error);
    Check(error == 0 && SameWide(set->lpszServiceInstanceName, kMachineNetworkName) &&
          set->dwOutputFlags == RESULT_IS_DELETED_, "machine-name", "deleted",
          error ? error : set->dwOutputFlags, RESULT_IS_DELETED_);
    length = sizeof(g_result);
    error = Next(lookup, 0, &length);
    Check(error == WSA_E_NO_MORE_, "machine-name", "deleted-only", error, WSA_E_NO_MORE_);
    g_api.end(lookup);
    CloseHandle(event);
}

/* A user's friendly name for a network that is not connected: listed after
   the networks, with Windows XP's sizes (it counts the friendly name's bytes
   twice). */
static void CheckUserNameChanges(void)
{
    WSAQUERYSETW_ *set = (WSAQUERYSETW_ *)g_result;
    WSAOVERLAPPED_ overlapped;
    HANDLE lookup, event;
    DWORD error, length, wantSize;

    event = CreateEventW(NULL, TRUE, FALSE, NULL);
    lookup = ListedLookup();
    error = RequestEventNotification(lookup, event, &overlapped);
    Check(error == WSA_IO_PENDING_, "user-name", "pending", error, WSA_IO_PENDING_);

    error = SetService(kUserNetworkName, kUserFriendlyName, RNRSERVICE_REGISTER_, NLA_FRIENDLY_NAME_);
    Check(error == 0, "user-name", "register", error, 0);
    Check(FriendlyNameExists(HKEY_CURRENT_USER_, kUserNetworkName), "user-name", "written", 0, 1);
    Check(Notified(event, &overlapped), "user-name", "notified", (DWORD)overlapped.Internal, 0);
    length = sizeof(g_result);
    error = Next(lookup, 0, &length);
    OutResult("user-name added", error);
    wantSize = sizeof(WSAQUERYSETW_) + WideBytes(kUserNetworkName) + 2 * WideBytes(kUserFriendlyName);
    Check(error == 0 && SameWide(set->lpszServiceInstanceName, kUserNetworkName) &&
          SameWide(set->lpszComment, kUserFriendlyName) && set->lpBlob == NULL &&
          set->dwOutputFlags == RESULT_IS_ADDED_, "user-name", "added", error ? error : set->dwOutputFlags,
          RESULT_IS_ADDED_);
    Check(error == 0 && set->dwSize == wantSize && length == wantSize, "user-name", "added-size", set->dwSize,
          wantSize);
    length = sizeof(g_result);
    error = Next(lookup, 0, &length);
    Check(error == WSA_E_NO_MORE_, "user-name", "added-only", error, WSA_E_NO_MORE_);

    /* A new lookup lists it last. */
    {
        HANDLE listing;
        DWORD count = 0, guard;
        BOOL last = FALSE;
        if (Begin(sizeof(WSAQUERYSETW_), NULL, NULL, 0, NULL, LUP_RETURN_ALL_, &listing) == 0) {
            for (guard = 0; guard < 64; guard++) {
                length = sizeof(g_result);
                if (Next(listing, 0, &length) != 0) break;
                count++;
                last = SameWide(set->lpszServiceInstanceName, kUserNetworkName) &&
                       set->dwOutputFlags == RESULT_IS_ADDED_;
            }
            g_api.end(listing);
        }
        Check(count == g_networkCount + g_namedNetworkCount + 1 && last, "user-name", "listed-last", count,
              g_networkCount + g_namedNetworkCount + 1);
    }

    /* Another friendly name for it: changed. */
    error = RequestEventNotification(lookup, event, &overlapped);
    Check(error == WSA_IO_PENDING_, "user-name", "pending-rename", error, WSA_IO_PENDING_);
    error = SetService(kUserNetworkName, kUserFriendlyName2, RNRSERVICE_REGISTER_, NLA_FRIENDLY_NAME_);
    Check(error == 0, "user-name", "rename", error, 0);
    Check(Notified(event, &overlapped), "user-name", "notified-rename", (DWORD)overlapped.Internal, 0);
    length = sizeof(g_result);
    error = Next(lookup, 0, &length);
    OutResult("user-name renamed", error);
    Check(error == 0 && SameWide(set->lpszServiceInstanceName, kUserNetworkName) &&
          SameWide(set->lpszComment, kUserFriendlyName2) && set->dwOutputFlags == RESULT_IS_CHANGED_,
          "user-name", "changed", error ? error : set->dwOutputFlags, RESULT_IS_CHANGED_);
    length = sizeof(g_result);
    error = Next(lookup, 0, &length);
    Check(error == WSA_E_NO_MORE_, "user-name", "changed-only", error, WSA_E_NO_MORE_);

    /* The name goes. Windows XP compares the previous names with the
       current ones only while there are current ones: the user's last
       friendly name going is not reported (the notification still fires). */
    error = RequestEventNotification(lookup, event, &overlapped);
    Check(error == WSA_IO_PENDING_, "user-name", "pending-delete", error, WSA_IO_PENDING_);
    error = SetService(kUserNetworkName, NULL, RNRSERVICE_DELETE_, 0);
    Check(error == 0, "user-name", "delete", error, 0);
    Check(!FriendlyNameExists(HKEY_CURRENT_USER_, kUserNetworkName), "user-name", "removed", 1, 0);
    Check(Notified(event, &overlapped), "user-name", "notified-delete", (DWORD)overlapped.Internal, 0);
    length = sizeof(g_result);
    error = Next(lookup, 0, &length);
    OutResult("user-name deleted", error);
    Check(error == WSA_E_NO_MORE_, "user-name", "last-deletion-not-reported", error, WSA_E_NO_MORE_);
    g_api.end(lookup);
    CloseHandle(event);
}

/* The user names the connected network: changed, with its friendly name;
   the name goes: changed again, without. */
static void CheckConnectedNetworkName(void)
{
    WSAQUERYSETW_ *set = (WSAQUERYSETW_ *)g_result;
    WSAOVERLAPPED_ overlapped;
    HANDLE lookup, event;
    DWORD error, length;

    if (g_networkCount == 0) {
        Out("NLATEST: INFO no connected network to name\r\n");
        return;
    }
    if (FriendlyNameExists(HKEY_CURRENT_USER_, g_networks[0].Name) ||
        FriendlyNameExists(HKEY_LOCAL_MACHINE_, g_networks[0].Name)) {
        Out("NLATEST: INFO the connected network has a friendly name already; left alone\r\n");
        return;
    }
    event = CreateEventW(NULL, TRUE, FALSE, NULL);
    lookup = ListedLookup();
    error = RequestEventNotification(lookup, event, &overlapped);
    Check(error == WSA_IO_PENDING_, "connected-name", "pending", error, WSA_IO_PENDING_);
    error = SetService(g_networks[0].Name, kConnectedFriendlyName, RNRSERVICE_REGISTER_, NLA_FRIENDLY_NAME_);
    Check(error == 0, "connected-name", "register", error, 0);
    Check(Notified(event, &overlapped), "connected-name", "notified", (DWORD)overlapped.Internal, 0);
    length = sizeof(g_result);
    error = Next(lookup, 0, &length);
    OutResult("connected-name named", error);
    Check(error == 0 && SameWide(set->lpszServiceInstanceName, g_networks[0].Name) &&
          SameWide(set->lpszComment, kConnectedFriendlyName) && FindBlob(set->lpBlob, NLA_INTERFACE_) != NULL &&
          set->dwOutputFlags == RESULT_IS_CHANGED_, "connected-name", "changed",
          error ? error : set->dwOutputFlags, RESULT_IS_CHANGED_);
    length = sizeof(g_result);
    error = Next(lookup, 0, &length);
    Check(error == WSA_E_NO_MORE_, "connected-name", "changed-only", error, WSA_E_NO_MORE_);

    error = RequestEventNotification(lookup, event, &overlapped);
    Check(error == WSA_IO_PENDING_, "connected-name", "pending-again", error, WSA_IO_PENDING_);
    error = SetService(g_networks[0].Name, NULL, RNRSERVICE_DELETE_, 0);
    Check(error == 0, "connected-name", "delete", error, 0);
    Check(Notified(event, &overlapped), "connected-name", "notified-again", (DWORD)overlapped.Internal, 0);
    length = sizeof(g_result);
    error = Next(lookup, 0, &length);
    OutResult("connected-name unnamed", error);
    Check(error == 0 && SameWide(set->lpszServiceInstanceName, g_networks[0].Name) && set->lpszComment == NULL &&
          set->dwOutputFlags == RESULT_IS_CHANGED_, "connected-name", "changed-again",
          error ? error : set->dwOutputFlags, RESULT_IS_CHANGED_);
    length = sizeof(g_result);
    error = Next(lookup, 0, &length);
    Check(error == WSA_E_NO_MORE_, "connected-name", "changed-again-only", error, WSA_E_NO_MORE_);
    g_api.end(lookup);
    CloseHandle(event);
}

/* After a change notification was asked for, every WSALookupServiceNext of
   a lookup that reported everything asks the NLA provider again (Windows
   XP's ws2_32 marks the lookup): asked before the lookup reported
   everything, asked again and again while nothing changes, and reporting a
   later change without a second request. */
static BOOL NextUntil(HANDLE lookup, const WCHAR *name, DWORD flags, DWORD milliseconds)
{
    WSAQUERYSETW_ *set = (WSAQUERYSETW_ *)g_result;
    DWORD started = GetTickCount(), length;
    do {
        length = sizeof(g_result);
        if (Next(lookup, 0, &length) == 0 && SameWide(set->lpszServiceInstanceName, name) &&
            set->dwOutputFlags == flags)
            return TRUE;
        Sleep(250);
    } while (GetTickCount() - started < milliseconds);
    return FALSE;
}

static void CheckLookupStaysOnProvider(void)
{
    WSAQUERYSETW_ *set = (WSAQUERYSETW_ *)g_result;
    WSAOVERLAPPED_ overlapped;
    HANDLE lookup, event;
    DWORD error, length, round, guard;

    event = CreateEventW(NULL, TRUE, FALSE, NULL);
    error = Begin(sizeof(WSAQUERYSETW_), NULL, NULL, 0, NULL, LUP_RETURN_ALL_, &lookup);
    Check(error == 0, "stays", "begin", error, 0);
    if (error != 0) { CloseHandle(event); return; }

    /* Asked for before anything was listed. */
    error = RequestEventNotification(lookup, event, &overlapped);
    Check(error == WSA_IO_PENDING_, "stays", "pending-before-listing", error, WSA_IO_PENDING_);
    for (guard = 0; guard < 64; guard++) {
        length = sizeof(g_result);
        if (Next(lookup, 0, &length) != 0) break;
    }
    /* Nothing changed: each further call says so (the provider is asked
       each time). */
    for (round = 0; round < 3; round++) {
        length = sizeof(g_result);
        error = Next(lookup, 0, &length);
        Check(error == WSA_E_NO_MORE_, "stays", "nothing-changed", error, WSA_E_NO_MORE_);
    }

    /* A change: notified, then reported. */
    error = SetService(kMachineNetworkName, kMachineFriendlyName, RNRSERVICE_REGISTER_,
                       NLA_ALLUSERS_NETWORK_ | NLA_FRIENDLY_NAME_);
    Check(error == 0, "stays", "register", error, 0);
    Check(Notified(event, &overlapped), "stays", "notified", (DWORD)overlapped.Internal, 0);
    length = sizeof(g_result);
    error = Next(lookup, 0, &length);
    Check(error == 0 && SameWide(set->lpszServiceInstanceName, kMachineNetworkName) &&
          set->dwOutputFlags == RESULT_IS_ADDED_, "stays", "added", error ? error : set->dwOutputFlags,
          RESULT_IS_ADDED_);
    for (round = 0; round < 2; round++) {
        length = sizeof(g_result);
        error = Next(lookup, 0, &length);
        Check(error == WSA_E_NO_MORE_, "stays", "added-only", error, WSA_E_NO_MORE_);
    }

    /* The next change, without asking again: reported all the same. */
    error = SetService(kMachineNetworkName, NULL, RNRSERVICE_DELETE_, NLA_ALLUSERS_NETWORK_);
    Check(error == 0, "stays", "delete", error, 0);
    Check(NextUntil(lookup, kMachineNetworkName, RESULT_IS_DELETED_, 15000), "stays", "deleted-without-request",
          0, 1);
    length = sizeof(g_result);
    error = Next(lookup, 0, &length);
    Check(error == WSA_E_NO_MORE_, "stays", "deleted-only", error, WSA_E_NO_MORE_);
    error = LastError(g_api.end(lookup));
    Check(error == 0, "stays", "end", error, 0);
    Check(WaitForSingleObject(event, 0) == WAIT_OBJECT_0_, "stays", "event-set", 0, 1);
    CloseHandle(event);
}

/* Names a run that was interrupted may have left. */
static void RemoveTestNames(void)
{
    if (FriendlyNameExists(HKEY_LOCAL_MACHINE_, kMachineNetworkName))
        SetService(kMachineNetworkName, NULL, RNRSERVICE_DELETE_, NLA_ALLUSERS_NETWORK_);
    if (FriendlyNameExists(HKEY_CURRENT_USER_, kUserNetworkName))
        SetService(kUserNetworkName, NULL, RNRSERVICE_DELETE_, 0);
}

/*===========================================================================
  Entry point.
===========================================================================*/
static FARPROC Resolve(HMODULE module, const char *name)
{
    return module != NULL ? GetProcAddress(module, name) : NULL;
}

void start(void)
{
    static const WCHAR ws2_32Name[] = { 'w','s','2','_','3','2','.','d','l','l', 0 };
    static const WCHAR iphlpapiName[] = { 'i','p','h','l','p','a','p','i','.','d','l','l', 0 };
    static const WCHAR dnsapiName[] = { 'd','n','s','a','p','i','.','d','l','l', 0 };
    static BYTE wsaData[512];
    HMODULE ws2_32 = LoadLibraryW(ws2_32Name);
    HMODULE iphlpapi = LoadLibraryW(iphlpapiName);
    HMODULE dnsapi = LoadLibraryW(dnsapiName);

    Out("NLATEST: START Windows XP's Network Location Awareness name space through Winsock 2\r\n");
    g_api.startup = (PFN_WSAStartup)Resolve(ws2_32, "WSAStartup");
    g_api.lastError = (PFN_WSAGetLastError)Resolve(ws2_32, "WSAGetLastError");
    g_api.begin = (PFN_WSALookupServiceBeginW)Resolve(ws2_32, "WSALookupServiceBeginW");
    g_api.next = (PFN_WSALookupServiceNextW)Resolve(ws2_32, "WSALookupServiceNextW");
    g_api.end = (PFN_WSALookupServiceEnd)Resolve(ws2_32, "WSALookupServiceEnd");
    g_api.setService = (PFN_WSASetServiceW)Resolve(ws2_32, "WSASetServiceW");
    g_api.ioctl = (PFN_WSANSPIoctl)Resolve(ws2_32, "WSANSPIoctl");
    g_api.inet_addr = (PFN_inet_addr)Resolve(ws2_32, "inet_addr");
    g_api.inet_ntoa = (PFN_inet_ntoa)Resolve(ws2_32, "inet_ntoa");
    g_api.getAdaptersInfo = (PFN_GetAdaptersInfo)Resolve(iphlpapi, "GetAdaptersInfo");
    g_api.getPerAdapterInfo = (PFN_GetPerAdapterInfo)Resolve(iphlpapi, "GetPerAdapterInfo");
    g_api.getBestInterface = (PFN_GetBestInterface)Resolve(iphlpapi, "GetBestInterface");
    g_api.dnsQuery = (PFN_DnsQuery_A)Resolve(dnsapi, "DnsQuery_A");
    g_api.dnsRecordListFree = (PFN_DnsRecordListFree)Resolve(dnsapi, "DnsRecordListFree");

    if (g_api.startup == NULL || g_api.lastError == NULL || g_api.begin == NULL || g_api.next == NULL ||
        g_api.end == NULL || g_api.setService == NULL || g_api.inet_addr == NULL || g_api.inet_ntoa == NULL ||
        g_api.startup(0x0202, wsaData) != 0) {
        Check(FALSE, "winsock", "start", GetLastError(), 0);
    } else {
        Check(g_api.ioctl != NULL, "winsock", "WSANSPIoctl", 0, 1);
        RemoveTestNames();
        ReadExpectedNetworks();
        CheckArguments();
        CheckListing(FALSE);
        CheckListing(TRUE);
        CheckChromiumQuestion();
        CheckPartsAndBuffer();
        CheckSetServiceArguments();
        if (g_api.ioctl != NULL) {
            CheckNotifications();
            CheckMachineNameChanges();
            CheckUserNameChanges();
            CheckConnectedNetworkName();
            CheckLookupStaysOnProvider();
        }
        RemoveTestNames();
    }

    Out("NLATEST: RESULT pass=");
    OutDec((DWORD)g_passed);
    Out(" fail=");
    OutDec((DWORD)g_failed);
    Out("\r\n");
    ExitProcess((UINT)g_failed);
}
