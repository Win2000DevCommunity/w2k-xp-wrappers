/*===========================================================================
  adaptersaddrtest.c -- on-target test of Windows XP's GetAdaptersAddresses
                        (Windows 2000 + ExWrapper: ExWsock; Windows XP SP3:
                        iphlpapi's own).

  The test derives, from the machine's own data, what Windows XP's
  GetAdaptersAddresses returns there, and compares. The sources are the same
  ones Windows XP's iphlpapi reads:
    - the adapter list of GetAdaptersInfo, then the static
      "MS TCP Loopback interface" record Windows XP appends to it;
    - GetIfEntry for each adapter's MTU and operational state;
    - the IPv4 address table (GetIpAddrTable, unordered) for the unicast
      addresses, and GetIgmpList for the multicast groups of each address;
    - the adapter's TCP/IP registry key
      (...\Services\Tcpip\Parameters\Interfaces\<adapter name>) for the DNS
      suffix, the DNS servers and the dynamic-DNS flags;
    - the Network Connections name of a LAN adapter
      (...\Control\Network\{4D36E972-...}\<adapter GUID>\Connection\Name).
  One "ADAPTADDR: PASS|FAIL <check> ..." line per check on the console and
  COM1, "ADAPTADDR: INFO ..." lines that record what was returned, and
  "ADAPTADDR: RESULT pass=<n> fail=<m>" at the end (the exit code is the
  number of failures):

    errors          no size pointer, a non-NULL Reserved, an unwritable
                    buffer: ERROR_INVALID_PARAMETER; an unknown family:
                    ERROR_NO_DATA, the size left alone;
    inet6           AF_INET6 on a stack without IPv6: ERROR_NO_DATA;
    size-probe      no buffer: ERROR_BUFFER_OVERFLOW and the size needed;
    size-short      one byte too few: ERROR_BUFFER_OVERFLOW, the same size;
    size-exact      exactly the size: success, *SizePointer untouched;
    size-larger     more than needed: success, *SizePointer untouched, the
                    whole buffer cleared first (the unused tail is zero);
    layout          Windows XP's packing: each adapter record (144 bytes),
                    then its friendly name, description and DNS suffix
                    (UTF-16) and its ANSI name, rounded up to 4 bytes, then
                    its unicast (48 bytes each), anycast, multicast and DNS
                    server records (24 bytes each), each followed by its
                    socket address rounded up to 4 bytes; the next adapter
                    right after; the last one ends exactly at the size;
    count           the adapters of GetAdaptersInfo, in its order, then the
                    loopback interface;
    adapter-<n>     index, name, description, hardware address, type, MTU,
                    operational state, flags and zone indices of adapter n;
    unicast-<n>     its IPv4 addresses: the address table's rows of the
                    adapter, primary addresses moved to the front, with
                    Windows XP's origins, DAD state, flags and lifetimes;
    multicast-<n>   the multicast groups joined on those addresses;
    dns-<n>         its DNS suffix and DNS servers from the registry;
    friendly-<n>    a LAN adapter's Network Connections name;
    loopback        the loopback record Windows XP adds (index 1, type 24,
                    named "MS TCP Loopback interface", 127.0.0.1);
    skip-unicast, skip-multicast, skip-dns, skip-friendly-name, prefix
                    the GAA_FLAG_* switches;
    inet            AF_INET returns what AF_UNSPEC does (no IPv6 stack).
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) LPVOID  WINAPI HeapAlloc(HANDLE, DWORD, SIZE_T);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE, DWORD, LPVOID);
__declspec(dllimport) INT     WINAPI MultiByteToWideChar(UINT, DWORD, const char *, INT, LPWSTR, INT);
/* The C runtime's time(), the clock Windows XP's iphlpapi measures address
   lifetimes against. */
__declspec(dllimport) LONG __cdecl time(LONG *);

typedef PVOID HKEY_;
__declspec(dllimport) LONG WINAPI RegOpenKeyExA(HKEY_, const char *, DWORD, DWORD, HKEY_ *);
__declspec(dllimport) LONG WINAPI RegQueryValueExA(HKEY_, const char *, DWORD *, DWORD *, BYTE *, DWORD *);
__declspec(dllimport) LONG WINAPI RegQueryValueExW(HKEY_, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
__declspec(dllimport) LONG WINAPI RegCloseKey(HKEY_);
#define HKEY_LOCAL_MACHINE_   ((HKEY_)(ULONG_PTR)0x80000002UL)
#define KEY_READ_             0x20019UL
#define REG_SZ_               1UL
#define REG_DWORD_            4UL

__declspec(dllimport) ULONG WINAPI inet_addr(const char *);

#define ERROR_SUCCESS_             0
#define ERROR_FILE_NOT_FOUND_      2
#define ERROR_INVALID_PARAMETER_   87
#define ERROR_BUFFER_OVERFLOW_     111
#define ERROR_NO_DATA_             232

#define AF_UNSPEC_  0
#define AF_INET_    2
#define AF_INET6_   23

/* GAA_FLAG_* */
#define GAA_FLAG_SKIP_UNICAST        0x0001
#define GAA_FLAG_SKIP_ANYCAST        0x0002
#define GAA_FLAG_SKIP_MULTICAST      0x0004
#define GAA_FLAG_SKIP_DNS_SERVER     0x0008
#define GAA_FLAG_INCLUDE_PREFIX      0x0010
#define GAA_FLAG_SKIP_FRIENDLY_NAME  0x0020

/* IP_ADAPTER_ADDRESSES.Flags and IP_ADAPTER_UNICAST_ADDRESS.Flags */
#define IP_ADAPTER_DDNS_ENABLED                0x01
#define IP_ADAPTER_REGISTER_ADAPTER_SUFFIX     0x02
#define IP_ADAPTER_DHCP_ENABLED                0x04
#define IP_ADAPTER_RECEIVE_ONLY                0x08
#define IP_ADAPTER_ADDRESS_DNS_ELIGIBLE        0x01
#define IP_ADAPTER_ADDRESS_TRANSIENT           0x02
#define IP_ADAPTER_ADDRESS_PRIMARY_XP          0x04   /* Windows XP leaves its "primary" mark */

/* MIB_IPADDRROW.wType */
#define MIB_IPADDR_PRIMARY    0x0001
#define MIB_IPADDR_TRANSIENT  0x0080

/*---------------------------------------------------------------------------
  The Windows XP SP1+ structures (iptypes.h).
---------------------------------------------------------------------------*/
typedef struct {
    SHORT  sin_family;
    USHORT sin_port;
    ULONG  sin_addr;               /* network byte order */
    BYTE   sin_zero[8];
} TEST_SOCKADDR_IN;

typedef struct { PVOID lpSockaddr; INT iSockaddrLength; } TEST_SOCKET_ADDRESS;

typedef struct _TEST_UNICAST {     /* IP_ADAPTER_UNICAST_ADDRESS, 48 bytes */
    ULONG  Length;
    DWORD  Flags;
    struct _TEST_UNICAST *Next;
    TEST_SOCKET_ADDRESS Address;
    INT    PrefixOrigin, SuffixOrigin, DadState;
    ULONG  ValidLifetime, PreferredLifetime, LeaseLifetime;
    ULONG  Padding;
} TEST_UNICAST;

typedef struct _TEST_ENTRY {       /* anycast, multicast and DNS server records, 24 bytes */
    ULONG  Length;
    DWORD  Flags;
    struct _TEST_ENTRY *Next;
    TEST_SOCKET_ADDRESS Address;
    ULONG  Padding;
} TEST_ENTRY;

typedef struct _TEST_PREFIX {      /* IP_ADAPTER_PREFIX, 24 bytes */
    ULONG  Length;
    DWORD  Flags;
    struct _TEST_PREFIX *Next;
    TEST_SOCKET_ADDRESS Address;
    ULONG  PrefixLength;
} TEST_PREFIX;

typedef struct _TEST_ADAPTER {     /* IP_ADAPTER_ADDRESSES (XP SP1+), 144 bytes */
    ULONG  Length;
    DWORD  IfIndex;
    struct _TEST_ADAPTER *Next;
    char  *AdapterName;
    TEST_UNICAST *FirstUnicastAddress;
    TEST_ENTRY   *FirstAnycastAddress;
    TEST_ENTRY   *FirstMulticastAddress;
    TEST_ENTRY   *FirstDnsServerAddress;
    WCHAR *DnsSuffix;
    WCHAR *Description;
    WCHAR *FriendlyName;
    BYTE   PhysicalAddress[8];
    ULONG  PhysicalAddressLength;
    ULONG  Flags;
    ULONG  Mtu;
    DWORD  IfType;
    INT    OperStatus;
    DWORD  Ipv6IfIndex;
    DWORD  ZoneIndices[16];
    TEST_PREFIX *FirstPrefix;
} TEST_ADAPTER;

/* compile-time size checks */
typedef char AssertUnicastSize[sizeof(TEST_UNICAST) == 48 ? 1 : -1];
typedef char AssertEntrySize[sizeof(TEST_ENTRY) == 24 ? 1 : -1];
typedef char AssertPrefixSize[sizeof(TEST_PREFIX) == 24 ? 1 : -1];
typedef char AssertAdapterSize[sizeof(TEST_ADAPTER) == 144 ? 1 : -1];

/* GetAdaptersInfo (iptypes.h), 640 bytes per adapter */
typedef struct _TEST_IP_ADDR_STRING {
    struct _TEST_IP_ADDR_STRING *Next;
    char  IpAddress[16];
    char  IpMask[16];
    DWORD Context;
} TEST_IP_ADDR_STRING;

typedef struct _TEST_ADAPTER_INFO {
    struct _TEST_ADAPTER_INFO *Next;
    DWORD ComboIndex;
    char  AdapterName[260];
    char  Description[132];
    UINT  AddressLength;
    BYTE  Address[8];
    DWORD Index;
    UINT  Type;
    UINT  DhcpEnabled;
    TEST_IP_ADDR_STRING *CurrentIpAddress;
    TEST_IP_ADDR_STRING IpAddressList;
    TEST_IP_ADDR_STRING GatewayList;
    TEST_IP_ADDR_STRING DhcpServer;
    BOOL  HaveWins;
    TEST_IP_ADDR_STRING PrimaryWinsServer;
    TEST_IP_ADDR_STRING SecondaryWinsServer;
    LONG  LeaseObtained;
    LONG  LeaseExpires;
} TEST_ADAPTER_INFO;

/* MIB_IPADDRTABLE / MIB_IFROW (iprtrmib.h) */
typedef struct {
    DWORD  dwAddr, dwIndex, dwMask, dwBCastAddr, dwReasmSize;
    USHORT unused1, wType;
} TEST_IPADDRROW;
typedef struct { DWORD dwNumEntries; TEST_IPADDRROW table[1]; } TEST_IPADDRTABLE;

typedef struct {
    WCHAR wszName[256];
    DWORD dwIndex, dwType, dwMtu, dwSpeed, dwPhysAddrLen;
    BYTE  bPhysAddr[8];
    DWORD dwAdminStatus, dwOperStatus, dwLastChange;
    DWORD dwInOctets, dwInUcastPkts, dwInNUcastPkts, dwInDiscards, dwInErrors, dwInUnknownProtos;
    DWORD dwOutOctets, dwOutUcastPkts, dwOutNUcastPkts, dwOutDiscards, dwOutErrors, dwOutQLen;
    DWORD dwDescrLen;
    BYTE  bDescr[256];
} TEST_IFROW;

typedef ULONG (WINAPI *PFN_GetAdaptersAddresses)(ULONG, ULONG, PVOID, TEST_ADAPTER *, ULONG *);
typedef DWORD (WINAPI *PFN_GetAdaptersInfo)(TEST_ADAPTER_INFO *, ULONG *);
typedef DWORD (WINAPI *PFN_GetIpAddrTable)(TEST_IPADDRTABLE *, ULONG *, BOOL);
typedef DWORD (WINAPI *PFN_GetIfEntry)(TEST_IFROW *);
typedef DWORD (WINAPI *PFN_GetIgmpList)(ULONG, ULONG *, ULONG *);

static PFN_GetAdaptersAddresses g_GetAdaptersAddresses;
static PFN_GetAdaptersInfo      g_GetAdaptersInfo;
static PFN_GetIpAddrTable       g_GetIpAddrTable;
static PFN_GetIfEntry           g_GetIfEntry;
static PFN_GetIgmpList          g_GetIgmpList;

static HANDLE g_heap;

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime). The serial port is
  opened per line and closed again, never held (see aesprovtest.c).
---------------------------------------------------------------------------*/
#define GENERIC_WRITE_         0x40000000UL
#define OPEN_EXISTING_         3UL
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitDecimal(DWORD value)
{
    char text[12];
    int position = 11;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void EmitSigned(LONG value)
{
    if (value < 0) { Emit("-"); EmitDecimal((DWORD)(-value)); }
    else EmitDecimal((DWORD)value);
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = digits[(value >> (28 - 4 * i)) & 0xF];
    text[10] = 0;
    Emit(text);
}

static void EmitNamed(const char *name, DWORD value)
{
    Emit(" "); Emit(name); Emit("="); EmitDecimal(value);
}

static void EmitNamedHex(const char *name, DWORD value)
{
    Emit(" "); Emit(name); Emit("="); EmitHex(value);
}

/* UTF-16 text as ASCII, '?' for anything else, quoted. */
static void EmitQuotedWide(const WCHAR *text)
{
    char narrow[2];
    narrow[1] = 0;
    Emit("\"");
    if (text == NULL) { Emit("(null)\""); return; }
    for (; *text != 0; text++) {
        narrow[0] = (*text >= 0x20 && *text < 0x7F) ? (char)*text : '?';
        Emit(narrow);
    }
    Emit("\"");
}

static void EmitQuotedAnsi(const char *text)
{
    Emit("\"");
    Emit(text != NULL ? text : "(null)");
    Emit("\"");
}

/* An IPv4 address held in network byte order, dotted. */
static void EmitAddress(ULONG networkOrder)
{
    const BYTE *octet = (const BYTE *)&networkOrder;
    int i;
    for (i = 0; i < 4; i++) {
        if (i != 0) Emit(".");
        EmitDecimal(octet[i]);
    }
}

/* "ADAPTADDR: PASS|FAIL <check>" -- the caller adds detail and ends the line. */
static void Verdict(BOOL passed, const char *check)
{
    Emit(passed ? "ADAPTADDR: PASS " : "ADAPTADDR: FAIL ");
    Emit(check);
    if (passed) g_passed++; else g_failed++;
}

/* "<check>-<n>" for the per-adapter checks. */
static const char *Numbered(const char *stem, DWORD number)
{
    static char text[40];
    DWORD length = 0, i;
    char digits[12];
    int position = 11;
    while (stem[length] != 0 && length < 24) { text[length] = stem[length]; length++; }
    text[length++] = '-';
    digits[position] = 0;
    do { digits[--position] = (char)('0' + number % 10); number /= 10; } while (number != 0);
    for (i = (DWORD)position; digits[i] != 0; i++) text[length++] = digits[i];
    text[length] = 0;
    return text;
}

/*---------------------------------------------------------------------------
  Small helpers (no C runtime).
---------------------------------------------------------------------------*/
static void Fill(void *memory, BYTE value, DWORD bytes)
{
    BYTE *at = (BYTE *)memory;
    while (bytes-- != 0) *at++ = value;
}

static DWORD AnsiLength(const char *text)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    return length;
}

static DWORD WideLength(const WCHAR *text)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    return length;
}

static BOOL AnsiEqual(const char *a, const char *b)
{
    if (a == NULL || b == NULL) return a == b;
    while (*a != 0 && *a == *b) { a++; b++; }
    return *a == *b;
}

static BOOL WideEqual(const WCHAR *a, const WCHAR *b)
{
    if (a == NULL || b == NULL) return a == b;
    while (*a != 0 && *a == *b) { a++; b++; }
    return *a == *b;
}

static BOOL BytesEqual(const BYTE *a, const BYTE *b, DWORD count)
{
    while (count-- != 0) if (*a++ != *b++) return FALSE;
    return TRUE;
}

static ULONG_PTR AlignUp4(ULONG_PTR value) { return (value + 3) & ~(ULONG_PTR)3; }

static ULONG HostOrder(ULONG networkOrder)
{
    return ((networkOrder & 0xFF) << 24) | ((networkOrder & 0xFF00) << 8) |
           ((networkOrder >> 8) & 0xFF00) | (networkOrder >> 24);
}

/* The number of prefix bits of a host-order mask as Windows XP's
   MaskToMaskLen counts them: 32 minus the trailing zero bits. */
static ULONG MaskLength(ULONG hostOrderMask)
{
    ULONG trailingZeros = 0;
    while (trailingZeros < 32 && (hostOrderMask & (1UL << trailingZeros)) == 0) trailingZeros++;
    return 32 - trailingZeros;
}

/* The current time in seconds since 1970, as Windows XP's iphlpapi reads it. */
static LONG CurrentUnixTime(void)
{
    return time(NULL);
}

static PVOID Allocate(DWORD bytes)
{
    return HeapAlloc(g_heap, 0, bytes != 0 ? bytes : 1);
}

static void Release(PVOID memory)
{
    if (memory != NULL) HeapFree(g_heap, 0, memory);
}

/*---------------------------------------------------------------------------
  The machine's data, as Windows XP's GetAdaptersAddresses reads it.
---------------------------------------------------------------------------*/
#define MAX_EXPECTED_ADAPTERS   16
#define MAX_EXPECTED_ADDRESSES  32

/* One adapter the result must contain, in order. */
typedef struct {
    char   name[260];
    char   description[132];
    DWORD  index;
    DWORD  type;
    DWORD  physicalLength;
    BYTE   physical[8];
    BOOL   dhcpEnabled;
    LONG   leaseExpires;
    const TEST_IP_ADDR_STRING *addressList;    /* GetAdaptersInfo's list (NULL: loopback) */
} EXPECTED_ADAPTER;

static EXPECTED_ADAPTER g_expected[MAX_EXPECTED_ADAPTERS];
static DWORD            g_expectedCount;
static TEST_ADAPTER_INFO *g_adapterInfo;
static TEST_IPADDRTABLE  *g_addressTable;

static const char g_loopbackName[] = "MS TCP Loopback interface";
#define LOOPBACK_INDEX  1
#define LOOPBACK_TYPE   24             /* MIB_IF_TYPE_LOOPBACK */

static void CopyAnsi(char *target, const char *source, DWORD capacity)
{
    DWORD i;
    for (i = 0; i + 1 < capacity && source[i] != 0; i++) target[i] = source[i];
    target[i] = 0;
}

/* GetAdaptersInfo's adapters with a name, then the loopback interface. */
static void CollectExpectedAdapters(void)
{
    ULONG size = 0;
    DWORD status;
    const TEST_ADAPTER_INFO *info;
    EXPECTED_ADAPTER *expected;

    g_expectedCount = 0;
    status = g_GetAdaptersInfo(NULL, &size);
    if (size != 0) {
        g_adapterInfo = (TEST_ADAPTER_INFO *)Allocate(size);
        status = g_GetAdaptersInfo(g_adapterInfo, &size);
        if (status != ERROR_SUCCESS_) { Release(g_adapterInfo); g_adapterInfo = NULL; }
    }
    Emit("ADAPTADDR: INFO GetAdaptersInfo"); EmitNamed("status", status); Emit("\r\n");
    for (info = g_adapterInfo; info != NULL && g_expectedCount < MAX_EXPECTED_ADAPTERS - 1; info = info->Next) {
        if (info->AdapterName[0] == 0) continue;
        expected = &g_expected[g_expectedCount++];
        CopyAnsi(expected->name, info->AdapterName, sizeof(expected->name));
        CopyAnsi(expected->description, info->Description, sizeof(expected->description));
        expected->index = info->Index;
        expected->type = info->Type;
        expected->physicalLength = info->AddressLength <= 8 ? info->AddressLength : 8;
        Fill(expected->physical, 0, 8);
        { DWORD i; for (i = 0; i < expected->physicalLength; i++) expected->physical[i] = info->Address[i]; }
        expected->dhcpEnabled = info->DhcpEnabled != 0;
        expected->leaseExpires = info->LeaseExpires;
        expected->addressList = &info->IpAddressList;
    }
    expected = &g_expected[g_expectedCount++];
    CopyAnsi(expected->name, g_loopbackName, sizeof(expected->name));
    CopyAnsi(expected->description, g_loopbackName, sizeof(expected->description));
    expected->index = LOOPBACK_INDEX;
    expected->type = LOOPBACK_TYPE;
    expected->physicalLength = 0;
    Fill(expected->physical, 0, 8);
    expected->dhcpEnabled = FALSE;
    expected->leaseExpires = 0;
    expected->addressList = NULL;
}

static void CollectAddressTable(void)
{
    ULONG size = 0;
    DWORD status, i;
    status = g_GetIpAddrTable(NULL, &size, FALSE);
    if (size != 0) {
        g_addressTable = (TEST_IPADDRTABLE *)Allocate(size);
        status = g_GetIpAddrTable(g_addressTable, &size, FALSE);
        if (status != ERROR_SUCCESS_) { Release(g_addressTable); g_addressTable = NULL; }
    }
    Emit("ADAPTADDR: INFO GetIpAddrTable"); EmitNamed("status", status);
    EmitNamed("rows", g_addressTable != NULL ? g_addressTable->dwNumEntries : 0); Emit("\r\n");
    for (i = 0; g_addressTable != NULL && i < g_addressTable->dwNumEntries; i++) {
        const TEST_IPADDRROW *row = &g_addressTable->table[i];
        Emit("ADAPTADDR: INFO   row "); EmitAddress(row->dwAddr);
        EmitNamed("index", row->dwIndex); Emit(" mask="); EmitAddress(row->dwMask);
        EmitNamedHex("type", row->wType); Emit("\r\n");
    }
}

/* Windows XP's MIB_IF_OPER_STATUS -> IF_OPER_STATUS map. */
static INT ExpectedOperStatus(DWORD mibOperStatus)
{
    static const INT map[6] = { 2, 2, 5, 5, 1, 1 };   /* Down, Down, Dormant, Dormant, Up, Up */
    return mibOperStatus < 6 ? map[mibOperStatus] : 4 /* Unknown */;
}

/* The unicast addresses Windows XP reports for an adapter, in its order. */
typedef struct {
    ULONG address;           /* network order */
    DWORD flags;
    INT   prefixOrigin, suffixOrigin;
} EXPECTED_UNICAST;

static DWORD ExpectedUnicast(const EXPECTED_ADAPTER *adapter, EXPECTED_UNICAST *out,
                             DWORD capacity, BOOL *receiveOnly)
{
    EXPECTED_UNICAST inTableOrder[MAX_EXPECTED_ADDRESSES];
    DWORD count = 0, i, written = 0;
    *receiveOnly = FALSE;
    for (i = 0; g_addressTable != NULL && i < g_addressTable->dwNumEntries; i++) {
        const TEST_IPADDRROW *row = &g_addressTable->table[i];
        EXPECTED_UNICAST *u;
        if (row->dwIndex != adapter->index || row->dwAddr == 0) continue;
        if ((row->dwAddr & 0xFF) == 0) { *receiveOnly = TRUE; continue; }   /* 0.x.x.x */
        if (count == MAX_EXPECTED_ADDRESSES) break;
        u = &inTableOrder[count++];
        u->address = row->dwAddr;
        u->prefixOrigin = 1; u->suffixOrigin = 1;                       /* Manual */
        if (adapter->dhcpEnabled) {
            if ((row->dwAddr & 0xFFFF) == 0xFEA9) { u->prefixOrigin = 2; u->suffixOrigin = 5; }  /* 169.254: WellKnown, Random */
            else { u->prefixOrigin = 3; u->suffixOrigin = 3; }                                   /* Dhcp */
        }
        u->flags = 0;
        /* DNS-eligible unless link-local or random. Windows XP compares the
           network-order address with 0x7F000001, so 127.0.0.1 itself counts
           as eligible; the test states the rule as Windows XP applies it. */
        if (u->suffixOrigin != 5 && row->dwAddr != 0x7F000001UL && (row->dwAddr & 0xFFFF) != 0xFEA9)
            u->flags |= IP_ADAPTER_ADDRESS_DNS_ELIGIBLE;
        if (row->wType & MIB_IPADDR_TRANSIENT) u->flags |= IP_ADAPTER_ADDRESS_TRANSIENT;
        if (row->wType & MIB_IPADDR_PRIMARY)   u->flags |= IP_ADAPTER_ADDRESS_PRIMARY_XP;
    }
    /* Windows XP's FixPrimaryOrder: the primary addresses go to the front,
       the last one found first; the others follow in table order. */
    for (i = count; i-- != 0;)
        if ((inTableOrder[i].flags & IP_ADAPTER_ADDRESS_PRIMARY_XP) && written < capacity)
            out[written++] = inTableOrder[i];
    for (i = 0; i < count; i++)
        if (!(inTableOrder[i].flags & IP_ADAPTER_ADDRESS_PRIMARY_XP) && written < capacity)
            out[written++] = inTableOrder[i];
    return written;
}

/* The multicast groups: GetIgmpList of each address, first occurrence kept. */
static DWORD ExpectedMulticast(const EXPECTED_ADAPTER *adapter, ULONG *out, DWORD capacity)
{
    static ULONG groups[256];
    DWORD count = 0, i, j, k;
    for (i = 0; g_addressTable != NULL && i < g_addressTable->dwNumEntries; i++) {
        const TEST_IPADDRROW *row = &g_addressTable->table[i];
        ULONG size = sizeof(groups);
        if (row->dwIndex != adapter->index || row->dwAddr == 0 || (row->dwAddr & 0xFF) == 0) continue;
        if (g_GetIgmpList == NULL || g_GetIgmpList(row->dwAddr, groups, &size) != ERROR_SUCCESS_) continue;
        for (j = 0; j < size / sizeof(ULONG); j++) {
            BOOL known = FALSE;
            for (k = 0; k < count; k++) if (out[k] == groups[j]) known = TRUE;
            if (!known && count < capacity) out[count++] = groups[j];
        }
    }
    return count;
}

/* The adapter's TCP/IP registry key (Windows XP opens it by adapter name). */
static HKEY_ OpenInterfaceKey(const char *adapterName)
{
    static const char prefix[] = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\";
    char path[400];
    HKEY_ key = NULL;
    DWORD length = 0, i;
    for (i = 0; prefix[i] != 0; i++) path[length++] = prefix[i];
    for (i = 0; adapterName[i] != 0 && length + 1 < sizeof(path); i++) path[length++] = adapterName[i];
    path[length] = 0;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE_, path, 0, KEY_READ_, &key) != ERROR_SUCCESS_) return NULL;
    return key;
}

/* Windows XP's DNS suffix and adapter flags from the registry. */
static void ExpectedDnsInfo(const EXPECTED_ADAPTER *adapter, WCHAR *suffix, DWORD *flags)
{
    static const WCHAR domainName[] = { 'D','o','m','a','i','n', 0 };
    static const WCHAR dhcpDomainName[] = { 'D','h','c','p','D','o','m','a','i','n', 0 };
    HKEY_ key = OpenInterfaceKey(adapter->name);
    DWORD type, size, value;
    LONG status;
    suffix[0] = 0;
    *flags = IP_ADAPTER_DDNS_ENABLED;
    if (key == NULL) return;
    size = 0x102;
    status = RegQueryValueExW(key, domainName, NULL, &type, (BYTE *)suffix, &size);
    if (status == ERROR_FILE_NOT_FOUND_) { size = 0; type = REG_SZ_; suffix[0] = 0; }
    else if (status != ERROR_SUCCESS_) { RegCloseKey(key); return; }
    if (type != REG_SZ_) { RegCloseKey(key); return; }
    if (size == 0 || suffix[0] == 0) {
        size = 0x102;
        status = RegQueryValueExW(key, dhcpDomainName, NULL, &type, (BYTE *)suffix, &size);
        if (status == ERROR_FILE_NOT_FOUND_) suffix[0] = 0;
        else if (status != ERROR_SUCCESS_) { RegCloseKey(key); return; }
    }
    size = sizeof(value);
    if (RegQueryValueExA(key, "RegistrationEnabled", NULL, &type, (BYTE *)&value, &size) == ERROR_SUCCESS_ &&
        type == REG_DWORD_ && size == 4 && value == 0)
        *flags &= ~(DWORD)IP_ADAPTER_DDNS_ENABLED;
    size = sizeof(value);
    if (RegQueryValueExA(key, "RegisterAdapterName", NULL, &type, (BYTE *)&value, &size) == ERROR_SUCCESS_ &&
        type == REG_DWORD_ && size == 4 && value != 0)
        *flags |= IP_ADAPTER_REGISTER_ADAPTER_SUFFIX;
    RegCloseKey(key);
}

/* Windows XP's DNS server list: NameServer, or DhcpNameServer when that is
   empty, split at spaces, commas and semicolons; an empty field ends it. */
static DWORD ExpectedDnsServers(const EXPECTED_ADAPTER *adapter, ULONG *out, DWORD capacity)
{
    char list[801];
    DWORD type, size, i, count = 0;
    LONG status;
    const char *field;
    HKEY_ key = OpenInterfaceKey(adapter->name);
    if (key == NULL) return 0;
    Fill(list, 0, sizeof(list));
    size = 800;
    status = RegQueryValueExA(key, "NameServer", NULL, &type, (BYTE *)list, &size);
    if (status == ERROR_FILE_NOT_FOUND_) { size = 0; type = REG_SZ_; }
    else if (status != ERROR_SUCCESS_ || type != REG_SZ_) { RegCloseKey(key); return 0; }
    if (size == 0 || list[0] == 0) {
        size = 800;
        status = RegQueryValueExA(key, "DhcpNameServer", NULL, &type, (BYTE *)list, &size);
        if (status == ERROR_FILE_NOT_FOUND_) size = 0;
        else if (status != ERROR_SUCCESS_) { RegCloseKey(key); return 0; }
    }
    RegCloseKey(key);
    if (size == 0 || list[0] == 0) return 0;
    for (i = 0; i < size && i < 800; i++)
        if (list[i] == ' ' || list[i] == ',' || list[i] == ';') list[i] = 0;
    list[size < 800 ? size : 800] = 0;
    for (field = list; *field != 0; field += AnsiLength(field) + 1) {
        ULONG address = inet_addr(field);
        if (address != 0xFFFFFFFFUL && count < capacity) out[count++] = address;
    }
    return count;
}

/* A LAN adapter's Network Connections name (what netman reads). */
static BOOL ConnectionName(const char *adapterName, WCHAR *name, DWORD capacity)
{
    static const char prefix[] = "SYSTEM\\CurrentControlSet\\Control\\Network\\"
                                 "{4D36E972-E325-11CE-BFC1-08002BE10318}\\";
    static const WCHAR valueName[] = { 'N','a','m','e', 0 };
    char path[400];
    HKEY_ key;
    DWORD length = 0, i, type, size = capacity * sizeof(WCHAR);
    BOOL found;
    for (i = 0; prefix[i] != 0; i++) path[length++] = prefix[i];
    for (i = 0; adapterName[i] != 0 && length + 12 < sizeof(path); i++) path[length++] = adapterName[i];
    for (i = 0; "\\Connection"[i] != 0; i++) path[length++] = "\\Connection"[i];
    path[length] = 0;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE_, path, 0, KEY_READ_, &key) != ERROR_SUCCESS_) return FALSE;
    found = RegQueryValueExW(key, valueName, NULL, &type, (BYTE *)name, &size) == ERROR_SUCCESS_ &&
            type == REG_SZ_;
    RegCloseKey(key);
    return found;
}

/*---------------------------------------------------------------------------
  Calling GetAdaptersAddresses.
---------------------------------------------------------------------------*/
/* A successful call with a buffer of exactly the size asked for; NULL on
   failure. *size receives that size. */
static TEST_ADAPTER *QueryAdapters(ULONG family, ULONG flags, ULONG *size, ULONG *status)
{
    TEST_ADAPTER *buffer;
    *size = 0;
    *status = g_GetAdaptersAddresses(family, flags, NULL, NULL, size);
    if (*status != ERROR_BUFFER_OVERFLOW_ || *size == 0) return NULL;
    buffer = (TEST_ADAPTER *)Allocate(*size);
    if (buffer == NULL) return NULL;
    *status = g_GetAdaptersAddresses(family, flags, NULL, buffer, size);
    if (*status != ERROR_SUCCESS_) { Release(buffer); return NULL; }
    return buffer;
}

static DWORD CountAdapters(const TEST_ADAPTER *list)
{
    DWORD count = 0;
    for (; list != NULL; list = list->Next) count++;
    return count;
}

/*---------------------------------------------------------------------------
  INFO dump of one result.
---------------------------------------------------------------------------*/
static void DumpSocketAddress(const TEST_SOCKET_ADDRESS *address)
{
    const TEST_SOCKADDR_IN *sa = (const TEST_SOCKADDR_IN *)address->lpSockaddr;
    if (sa == NULL) { Emit(" (no sockaddr)"); return; }
    Emit(" ");
    if (sa->sin_family == AF_INET_) EmitAddress(sa->sin_addr);
    else { Emit("family "); EmitDecimal((DWORD)sa->sin_family); }
    EmitNamed("salen", (DWORD)address->iSockaddrLength);
}

static void DumpAdapters(const TEST_ADAPTER *list)
{
    DWORD number = 0, i;
    LONG now = CurrentUnixTime();
    for (; list != NULL; list = list->Next, number++) {
        const TEST_UNICAST *u;
        const TEST_ENTRY *e;
        const TEST_PREFIX *p;
        Emit("ADAPTADDR: INFO adapter "); EmitDecimal(number);
        EmitNamed("length", list->Length); EmitNamed("ifindex", list->IfIndex);
        Emit(" name="); EmitQuotedAnsi(list->AdapterName); Emit("\r\n");
        Emit("ADAPTADDR: INFO   description="); EmitQuotedWide(list->Description);
        Emit(" friendly="); EmitQuotedWide(list->FriendlyName);
        Emit(" suffix="); EmitQuotedWide(list->DnsSuffix); Emit("\r\n");
        Emit("ADAPTADDR: INFO  "); EmitNamed("type", list->IfType); EmitNamed("mtu", list->Mtu);
        EmitNamed("oper", (DWORD)list->OperStatus); EmitNamedHex("flags", list->Flags);
        EmitNamed("ipv6index", list->Ipv6IfIndex); Emit(" physical=");
        for (i = 0; i < list->PhysicalAddressLength && i < 8; i++) {
            static const char digits[] = "0123456789ABCDEF";
            char pair[3];
            pair[0] = digits[list->PhysicalAddress[i] >> 4]; pair[1] = digits[list->PhysicalAddress[i] & 15]; pair[2] = 0;
            if (i != 0) Emit("-");
            Emit(pair);
        }
        Emit(" zones=");
        for (i = 0; i < 16; i++) { if (i != 0) Emit(","); EmitDecimal(list->ZoneIndices[i]); }
        Emit("\r\n");
        for (u = list->FirstUnicastAddress; u != NULL; u = u->Next) {
            Emit("ADAPTADDR: INFO   unicast"); DumpSocketAddress(&u->Address);
            EmitNamed("length", u->Length); EmitNamedHex("flags", u->Flags);
            EmitNamed("prefix", (DWORD)u->PrefixOrigin); EmitNamed("suffix", (DWORD)u->SuffixOrigin);
            EmitNamed("dad", (DWORD)u->DadState);
            Emit(" valid+now="); EmitSigned((LONG)u->ValidLifetime + now);
            Emit(" preferred+now="); EmitSigned((LONG)u->PreferredLifetime + now);
            Emit(" lease+now="); EmitSigned((LONG)u->LeaseLifetime + now); Emit("\r\n");
        }
        for (e = list->FirstAnycastAddress; e != NULL; e = e->Next) {
            Emit("ADAPTADDR: INFO   anycast"); DumpSocketAddress(&e->Address); Emit("\r\n");
        }
        for (e = list->FirstMulticastAddress; e != NULL; e = e->Next) {
            Emit("ADAPTADDR: INFO   multicast"); DumpSocketAddress(&e->Address);
            EmitNamed("length", e->Length); EmitNamedHex("flags", e->Flags); Emit("\r\n");
        }
        for (e = list->FirstDnsServerAddress; e != NULL; e = e->Next) {
            Emit("ADAPTADDR: INFO   dns"); DumpSocketAddress(&e->Address);
            EmitNamed("length", e->Length); Emit("\r\n");
        }
        for (p = list->FirstPrefix; p != NULL; p = p->Next) {
            Emit("ADAPTADDR: INFO   prefix"); DumpSocketAddress(&p->Address);
            EmitNamed("bits", p->PrefixLength); Emit("\r\n");
        }
    }
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static void CheckErrors(void)
{
    BYTE scratch[sizeof(TEST_ADAPTER)];
    ULONG size, nullSizeStatus, reservedStatus, badBufferStatus, familyStatus, familySize;
    nullSizeStatus = g_GetAdaptersAddresses(AF_UNSPEC_, 0, NULL, (TEST_ADAPTER *)scratch, NULL);
    size = sizeof(scratch);
    reservedStatus = g_GetAdaptersAddresses(AF_UNSPEC_, 0, scratch, NULL, &size);
    size = sizeof(scratch);
    badBufferStatus = g_GetAdaptersAddresses(AF_UNSPEC_, 0, NULL, (TEST_ADAPTER *)(ULONG_PTR)0x10, &size);
    familySize = 0x1234;
    familyStatus = g_GetAdaptersAddresses(5, 0, NULL, NULL, &familySize);
    Verdict(nullSizeStatus == ERROR_INVALID_PARAMETER_ && reservedStatus == ERROR_INVALID_PARAMETER_ &&
            badBufferStatus == ERROR_INVALID_PARAMETER_ && familyStatus == ERROR_NO_DATA_ &&
            familySize == 0x1234, "errors");
    EmitNamed("no-size", nullSizeStatus); EmitNamed("reserved", reservedStatus);
    EmitNamed("bad-buffer", badBufferStatus); EmitNamed("family-5", familyStatus);
    EmitNamedHex("family-5-size", familySize); Emit("\r\n");
}

static void CheckInet6(void)
{
    ULONG size = 0, status = g_GetAdaptersAddresses(AF_INET6_, 0, NULL, NULL, &size);
    Verdict(status == ERROR_NO_DATA_ && size == 0, "inet6");
    EmitNamed("status", status); EmitNamed("size", size); Emit("\r\n");
}

/* The size contract; returns the size needed (0 if the probe failed). */
static ULONG CheckSizes(void)
{
    ULONG needed = 0, size, status, i;
    BYTE *buffer;
    BOOL tailZero = TRUE;

    status = g_GetAdaptersAddresses(AF_UNSPEC_, 0, NULL, NULL, &needed);
    Verdict(status == ERROR_BUFFER_OVERFLOW_ && needed >= sizeof(TEST_ADAPTER), "size-probe");
    EmitNamed("status", status); EmitNamed("needed", needed); Emit("\r\n");
    if (status != ERROR_BUFFER_OVERFLOW_ || needed < sizeof(TEST_ADAPTER)) return 0;

    buffer = (BYTE *)Allocate(needed + 64);
    size = needed - 1;
    status = g_GetAdaptersAddresses(AF_UNSPEC_, 0, NULL, (TEST_ADAPTER *)buffer, &size);
    Verdict(status == ERROR_BUFFER_OVERFLOW_ && size == needed, "size-short");
    EmitNamed("status", status); EmitNamed("size", size); Emit("\r\n");

    Fill(buffer, 0xCC, needed + 64);
    size = needed;
    status = g_GetAdaptersAddresses(AF_UNSPEC_, 0, NULL, (TEST_ADAPTER *)buffer, &size);
    Verdict(status == ERROR_SUCCESS_ && size == needed, "size-exact");
    EmitNamed("status", status); EmitNamed("size-after", size); Emit("\r\n");

    Fill(buffer, 0xCC, needed + 64);
    size = needed + 64;
    status = g_GetAdaptersAddresses(AF_UNSPEC_, 0, NULL, (TEST_ADAPTER *)buffer, &size);
    for (i = needed; i < needed + 64; i++) if (buffer[i] != 0) tailZero = FALSE;
    Verdict(status == ERROR_SUCCESS_ && size == needed + 64 && tailZero, "size-larger");
    EmitNamed("status", status); EmitNamed("size-after", size); EmitNamed("tail-zero", tailZero);
    Emit("\r\n");
    Release(buffer);
    return needed;
}

/* Windows XP's packing order and alignment, record by record. */
static void CheckLayout(const TEST_ADAPTER *list, ULONG size)
{
    const BYTE *start = (const BYTE *)list;
    const TEST_ADAPTER *adapter;
    ULONG_PTR cursor = (ULONG_PTR)list;
    BOOL ok = TRUE;
    DWORD number = 0, where = 0;

    for (adapter = list; adapter != NULL && ok; adapter = adapter->Next, number++) {
        const TEST_UNICAST *u;
        const TEST_ENTRY *e;
        if ((ULONG_PTR)adapter != cursor || adapter->Length != sizeof(TEST_ADAPTER)) { ok = FALSE; where = 1; break; }
        cursor += sizeof(TEST_ADAPTER);
        if ((ULONG_PTR)adapter->FriendlyName != cursor) { ok = FALSE; where = 2; break; }
        cursor += (WideLength(adapter->FriendlyName) + 1) * sizeof(WCHAR);
        if ((ULONG_PTR)adapter->Description != cursor) { ok = FALSE; where = 3; break; }
        cursor += (WideLength(adapter->Description) + 1) * sizeof(WCHAR);
        if ((ULONG_PTR)adapter->DnsSuffix != cursor) { ok = FALSE; where = 4; break; }
        cursor += (WideLength(adapter->DnsSuffix) + 1) * sizeof(WCHAR);
        if ((ULONG_PTR)adapter->AdapterName != cursor) { ok = FALSE; where = 5; break; }
        cursor = AlignUp4(cursor + AnsiLength(adapter->AdapterName) + 1);
        for (u = adapter->FirstUnicastAddress; u != NULL; u = u->Next) {
            if ((ULONG_PTR)u != cursor || u->Length != sizeof(TEST_UNICAST) ||
                (ULONG_PTR)u->Address.lpSockaddr != cursor + sizeof(TEST_UNICAST)) { ok = FALSE; where = 6; break; }
            cursor = AlignUp4(cursor + sizeof(TEST_UNICAST) + (ULONG)u->Address.iSockaddrLength);
        }
        if (!ok) break;
        for (e = adapter->FirstAnycastAddress; e != NULL; e = e->Next) {
            if ((ULONG_PTR)e != cursor || (ULONG_PTR)e->Address.lpSockaddr != cursor + sizeof(TEST_ENTRY)) { ok = FALSE; where = 7; break; }
            cursor = AlignUp4(cursor + sizeof(TEST_ENTRY) + (ULONG)e->Address.iSockaddrLength);
        }
        if (!ok) break;
        for (e = adapter->FirstMulticastAddress; e != NULL; e = e->Next) {
            if ((ULONG_PTR)e != cursor || e->Length != sizeof(TEST_ENTRY) ||
                (ULONG_PTR)e->Address.lpSockaddr != cursor + sizeof(TEST_ENTRY)) { ok = FALSE; where = 8; break; }
            cursor = AlignUp4(cursor + sizeof(TEST_ENTRY) + (ULONG)e->Address.iSockaddrLength);
        }
        if (!ok) break;
        for (e = adapter->FirstDnsServerAddress; e != NULL; e = e->Next) {
            if ((ULONG_PTR)e != cursor || e->Length != sizeof(TEST_ENTRY) ||
                (ULONG_PTR)e->Address.lpSockaddr != cursor + sizeof(TEST_ENTRY)) { ok = FALSE; where = 9; break; }
            cursor = AlignUp4(cursor + sizeof(TEST_ENTRY) + (ULONG)e->Address.iSockaddrLength);
        }
        if (!ok) break;
        if (adapter->FirstPrefix != NULL) { ok = FALSE; where = 10; break; }
    }
    if (ok && cursor - (ULONG_PTR)start != size) { ok = FALSE; where = 11; }
    Verdict(ok, "layout");
    EmitNamed("adapters", CountAdapters(list)); EmitNamed("size", size);
    EmitNamed("packed", (DWORD)(cursor - (ULONG_PTR)start));
    if (!ok) { EmitNamed("broken-at-adapter", number); EmitNamed("step", where); }
    Emit("\r\n");
}

static void CheckAdapter(const TEST_ADAPTER *adapter, const EXPECTED_ADAPTER *expected, DWORD number,
                         DWORD expectedFlags, const WCHAR *expectedSuffix)
{
    WCHAR description[133];
    TEST_IFROW row;
    BOOL haveRow, ok;
    DWORD i, problems = 0;
    INT operStatus = 0;
    ULONG mtu = 0;

    MultiByteToWideChar(0 /* CP_ACP */, 0, expected->description, -1, description, 133);
    Fill(&row, 0, sizeof(row));
    row.dwIndex = expected->index;
    haveRow = g_GetIfEntry(&row) == ERROR_SUCCESS_;
    if (haveRow) { operStatus = ExpectedOperStatus(row.dwOperStatus); mtu = row.dwMtu; }

    if (adapter->IfIndex != expected->index) problems |= 0x0001;
    if (!AnsiEqual(adapter->AdapterName, expected->name)) problems |= 0x0002;
    if (!WideEqual(adapter->Description, description)) problems |= 0x0004;
    if (adapter->PhysicalAddressLength != expected->physicalLength ||
        !BytesEqual(adapter->PhysicalAddress, expected->physical, expected->physicalLength)) problems |= 0x0008;
    if (adapter->IfType != expected->type) problems |= 0x0010;
    if (!haveRow || adapter->Mtu != mtu || adapter->OperStatus != operStatus) problems |= 0x0020;
    if (adapter->Flags != expectedFlags) problems |= 0x0040;
    if (!WideEqual(adapter->DnsSuffix, expectedSuffix)) problems |= 0x0080;
    if (adapter->Ipv6IfIndex != 0 || adapter->FirstAnycastAddress != NULL) problems |= 0x0100;
    for (i = 0; i < 16; i++) {
        DWORD zone = i < 4 ? expected->index : (i < 14 ? 1 : 0);
        if (adapter->ZoneIndices[i] != zone) problems |= 0x0200;
    }
    ok = problems == 0;
    Verdict(ok, Numbered("adapter", number));
    EmitNamed("index", adapter->IfIndex); EmitNamed("mtu", adapter->Mtu); EmitNamed("expected-mtu", mtu);
    EmitNamed("oper", (DWORD)adapter->OperStatus); EmitNamed("expected-oper", (DWORD)operStatus);
    EmitNamedHex("flags", adapter->Flags); EmitNamedHex("expected-flags", expectedFlags);
    if (!ok) EmitNamedHex("problems", problems);
    Emit("\r\n");
}

static void CheckUnicast(const TEST_ADAPTER *adapter, const EXPECTED_ADAPTER *expected, DWORD number)
{
    EXPECTED_UNICAST wanted[MAX_EXPECTED_ADDRESSES];
    BOOL receiveOnly;
    DWORD count = ExpectedUnicast(expected, wanted, MAX_EXPECTED_ADDRESSES, &receiveOnly), i = 0;
    const TEST_UNICAST *u;
    LONG now = CurrentUnixTime();
    DWORD problems = 0;
    for (u = adapter->FirstUnicastAddress; u != NULL; u = u->Next, i++) {
        const TEST_SOCKADDR_IN *sa = (const TEST_SOCKADDR_IN *)u->Address.lpSockaddr;
        LONG lifetimeEnd = (LONG)u->ValidLifetime + now;
        LONG difference = lifetimeEnd - expected->leaseExpires;
        if (i >= count) { problems |= 0x01; break; }
        if (sa == NULL || u->Address.iSockaddrLength != 16 || sa->sin_family != AF_INET_ ||
            sa->sin_port != 0 || sa->sin_addr != wanted[i].address) problems |= 0x02;
        if (u->Flags != wanted[i].flags) problems |= 0x04;
        if (u->PrefixOrigin != wanted[i].prefixOrigin || u->SuffixOrigin != wanted[i].suffixOrigin) problems |= 0x08;
        if (u->DadState != 4 /* IpDadStatePreferred */) problems |= 0x10;
        if (u->ValidLifetime != u->PreferredLifetime || u->ValidLifetime != u->LeaseLifetime ||
            difference < -10 || difference > 10) problems |= 0x20;
    }
    if (i != count) problems |= 0x40;
    if (((adapter->Flags & IP_ADAPTER_RECEIVE_ONLY) != 0) != receiveOnly) problems |= 0x80;
    Verdict(problems == 0, Numbered("unicast", number));
    EmitNamed("addresses", i); EmitNamed("expected", count);
    if (problems != 0) EmitNamedHex("problems", problems);
    Emit("\r\n");
}

static void CheckMulticast(const TEST_ADAPTER *adapter, const EXPECTED_ADAPTER *expected, DWORD number)
{
    ULONG wanted[64];
    DWORD count = ExpectedMulticast(expected, wanted, 64), i = 0;
    const TEST_ENTRY *e;
    BOOL ok = TRUE;
    for (e = adapter->FirstMulticastAddress; e != NULL; e = e->Next, i++) {
        const TEST_SOCKADDR_IN *sa = (const TEST_SOCKADDR_IN *)e->Address.lpSockaddr;
        if (i >= count || sa == NULL || e->Address.iSockaddrLength != 16 || sa->sin_family != AF_INET_ ||
            sa->sin_addr != wanted[i] || e->Flags != 0) { ok = FALSE; break; }
    }
    if (i != count) ok = FALSE;
    Verdict(ok, Numbered("multicast", number));
    EmitNamed("groups", i); EmitNamed("expected", count); Emit("\r\n");
}

static void CheckDns(const TEST_ADAPTER *adapter, const EXPECTED_ADAPTER *expected, DWORD number)
{
    ULONG wanted[32];
    DWORD count = ExpectedDnsServers(expected, wanted, 32), i = 0;
    const TEST_ENTRY *e;
    BOOL ok = TRUE;
    for (e = adapter->FirstDnsServerAddress; e != NULL; e = e->Next, i++) {
        const TEST_SOCKADDR_IN *sa = (const TEST_SOCKADDR_IN *)e->Address.lpSockaddr;
        if (i >= count || sa == NULL || e->Address.iSockaddrLength != 16 || sa->sin_family != AF_INET_ ||
            sa->sin_addr != wanted[i]) { ok = FALSE; break; }
    }
    if (i != count) ok = FALSE;
    Verdict(ok, Numbered("dns", number));
    EmitNamed("servers", i); EmitNamed("expected", count);
    Emit(" suffix="); EmitQuotedWide(adapter->DnsSuffix); Emit("\r\n");
}

static void CheckFriendlyName(const TEST_ADAPTER *adapter, const EXPECTED_ADAPTER *expected, DWORD number)
{
    WCHAR name[260], fallback[260];
    BOOL lan = ConnectionName(expected->name, name, 259);
    name[259] = 0;
    if (lan) {
        Verdict(WideEqual(adapter->FriendlyName, name), Numbered("friendly", number));
        Emit(" name="); EmitQuotedWide(adapter->FriendlyName); Emit(" connection="); EmitQuotedWide(name);
        Emit("\r\n");
        return;
    }
    /* No LAN connection: Windows XP falls back to the interface name mappers
       and then to the adapter name itself. */
    MultiByteToWideChar(0, 0, expected->name, -1, fallback, 260);
    Emit("ADAPTADDR: INFO friendly-"); EmitDecimal(number); Emit(" name="); EmitQuotedWide(adapter->FriendlyName);
    EmitNamed("is-adapter-name", WideEqual(adapter->FriendlyName, fallback)); Emit("\r\n");
}

static void CheckLoopback(const TEST_ADAPTER *list)
{
    const TEST_ADAPTER *last = list;
    WCHAR loopbackWide[32];
    BOOL ok;
    while (last != NULL && last->Next != NULL) last = last->Next;
    MultiByteToWideChar(0, 0, g_loopbackName, -1, loopbackWide, 32);
    ok = last != NULL && last->IfIndex == LOOPBACK_INDEX && last->IfType == LOOPBACK_TYPE &&
         AnsiEqual(last->AdapterName, g_loopbackName) && WideEqual(last->Description, loopbackWide) &&
         WideEqual(last->FriendlyName, loopbackWide) &&
         last->PhysicalAddressLength == 0 && last->FirstDnsServerAddress == NULL &&
         last->DnsSuffix != NULL && last->DnsSuffix[0] == 0 &&
         last->FirstUnicastAddress != NULL && last->FirstUnicastAddress->Address.lpSockaddr != NULL &&
         ((const TEST_SOCKADDR_IN *)last->FirstUnicastAddress->Address.lpSockaddr)->sin_addr == 0x0100007FUL;
    Verdict(ok, "loopback");
    if (last != NULL) {
        Emit(" name="); EmitQuotedAnsi(last->AdapterName); Emit(" friendly="); EmitQuotedWide(last->FriendlyName);
        EmitNamed("index", last->IfIndex); EmitNamed("type", last->IfType);
    }
    Emit("\r\n");
}

/* The adapters in order: what GetAdaptersInfo lists, then the loopback. */
static void CheckContent(const TEST_ADAPTER *list)
{
    const TEST_ADAPTER *adapter;
    DWORD number, count = CountAdapters(list);
    BOOL sameOrder = count == g_expectedCount;
    for (adapter = list, number = 0; adapter != NULL && number < g_expectedCount; adapter = adapter->Next, number++)
        if (!AnsiEqual(adapter->AdapterName, g_expected[number].name)) sameOrder = FALSE;
    Verdict(sameOrder, "count");
    EmitNamed("adapters", count); EmitNamed("expected", g_expectedCount); Emit("\r\n");
    if (!sameOrder) return;

    for (adapter = list, number = 0; adapter != NULL; adapter = adapter->Next, number++) {
        const EXPECTED_ADAPTER *expected = &g_expected[number];
        WCHAR suffix[130];
        DWORD flags;
        BOOL receiveOnly;
        EXPECTED_UNICAST ignored[MAX_EXPECTED_ADDRESSES];
        ExpectedDnsInfo(expected, suffix, &flags);
        suffix[129] = 0;
        if (expected->dhcpEnabled) flags |= IP_ADAPTER_DHCP_ENABLED;
        ExpectedUnicast(expected, ignored, MAX_EXPECTED_ADDRESSES, &receiveOnly);
        if (receiveOnly) flags |= IP_ADAPTER_RECEIVE_ONLY;
        CheckAdapter(adapter, expected, number, flags, suffix);
        CheckUnicast(adapter, expected, number);
        CheckMulticast(adapter, expected, number);
        CheckDns(adapter, expected, number);
        CheckFriendlyName(adapter, expected, number);
    }
    CheckLoopback(list);
}

/* GAA_FLAG_SKIP_*: the lists asked away are absent, the rest unchanged. */
static void CheckSkipFlag(const char *check, ULONG flag)
{
    ULONG size, status;
    TEST_ADAPTER *list = QueryAdapters(AF_UNSPEC_, flag, &size, &status);
    const TEST_ADAPTER *adapter;
    BOOL ok = list != NULL && CountAdapters(list) == g_expectedCount;
    for (adapter = list; adapter != NULL; adapter = adapter->Next) {
        if ((flag & GAA_FLAG_SKIP_UNICAST) && adapter->FirstUnicastAddress != NULL) ok = FALSE;
        if (!(flag & GAA_FLAG_SKIP_UNICAST) && adapter->FirstUnicastAddress == NULL &&
            adapter->IfIndex == LOOPBACK_INDEX) ok = FALSE;
        if ((flag & GAA_FLAG_SKIP_MULTICAST) && adapter->FirstMulticastAddress != NULL) ok = FALSE;
        if ((flag & GAA_FLAG_SKIP_DNS_SERVER) && adapter->FirstDnsServerAddress != NULL) ok = FALSE;
        if ((flag & GAA_FLAG_SKIP_FRIENDLY_NAME) &&
            (adapter->FriendlyName == NULL || adapter->FriendlyName[0] != 0)) ok = FALSE;
        if (adapter->FirstPrefix != NULL) ok = FALSE;
    }
    Verdict(ok, check);
    EmitNamed("status", status); EmitNamed("size", size); Emit("\r\n");
    Release(list);
}

/* GAA_FLAG_INCLUDE_PREFIX: the on-link prefix of each configured address. */
static void CheckPrefixes(void)
{
    ULONG size, status;
    TEST_ADAPTER *list = QueryAdapters(AF_UNSPEC_, GAA_FLAG_INCLUDE_PREFIX, &size, &status);
    const TEST_ADAPTER *adapter;
    DWORD number = 0, total = 0;
    BOOL ok = list != NULL && CountAdapters(list) == g_expectedCount;
    for (adapter = list; ok && adapter != NULL; adapter = adapter->Next, number++) {
        const EXPECTED_ADAPTER *expected = &g_expected[number];
        ULONG prefixes[32], lengths[32];
        DWORD count = 0, i, j;
        const TEST_IP_ADDR_STRING *entry;
        const TEST_PREFIX *p;
        for (entry = expected->addressList; entry != NULL; entry = entry->Next) {
            ULONG address, mask, prefix, bits;
            BOOL known = FALSE;
            if (entry->IpAddress[0] == 0) continue;
            address = inet_addr(entry->IpAddress);
            mask = inet_addr(entry->IpMask);
            prefix = address & mask;
            bits = MaskLength(HostOrder(mask));
            for (j = 0; j < count; j++) if (prefixes[j] == prefix && lengths[j] == bits) known = TRUE;
            if (!known && count < 32) { prefixes[count] = prefix; lengths[count] = bits; count++; }
        }
        for (p = adapter->FirstPrefix, i = 0; p != NULL; p = p->Next, i++) {
            const TEST_SOCKADDR_IN *sa = (const TEST_SOCKADDR_IN *)p->Address.lpSockaddr;
            if (i >= count || p->Length != sizeof(TEST_PREFIX) || p->Flags != 0 || sa == NULL ||
                p->Address.iSockaddrLength != 16 || sa->sin_family != AF_INET_ ||
                sa->sin_addr != prefixes[i] || p->PrefixLength != lengths[i]) { ok = FALSE; break; }
        }
        if (i != count) ok = FALSE;
        total += i;
    }
    Verdict(ok, "prefix");
    EmitNamed("status", status); EmitNamed("prefixes", total); Emit("\r\n");
    if (list != NULL) DumpAdapters(list);
    Release(list);
}

static void CheckInet(ULONG unspecifiedSize, const TEST_ADAPTER *unspecified)
{
    ULONG size, status;
    TEST_ADAPTER *list = QueryAdapters(AF_INET_, 0, &size, &status);
    const TEST_ADAPTER *a, *b;
    BOOL ok = list != NULL && size == unspecifiedSize && CountAdapters(list) == CountAdapters(unspecified);
    for (a = list, b = unspecified; ok && a != NULL && b != NULL; a = a->Next, b = b->Next)
        if (!AnsiEqual(a->AdapterName, b->AdapterName) || a->IfIndex != b->IfIndex) ok = FALSE;
    Verdict(ok, "inet");
    EmitNamed("status", status); EmitNamed("size", size); EmitNamed("unspec-size", unspecifiedSize);
    Emit("\r\n");
    Release(list);
}

static BOOL ResolveFunctions(void)
{
    static const WCHAR iphlpapiName[] = { 'i','p','h','l','p','a','p','i','.','d','l','l', 0 };
    HMODULE iphlpapi = LoadLibraryW(iphlpapiName);
    if (iphlpapi == NULL) return FALSE;
#ifdef ADAPTERS_TEST_MODULE
    /* Lab build (-DADAPTERS_TEST_MODULE=L"name.dll"): GetAdaptersAddresses from
       that module -- a new ExWsock under another name, next to the program --
       instead of the installed one, to try a change before it is installed. */
    {
        HMODULE module = LoadLibraryW(ADAPTERS_TEST_MODULE);
        g_GetAdaptersAddresses = module != NULL
            ? (PFN_GetAdaptersAddresses)GetProcAddress(module, "GetAdaptersAddresses") : NULL;
    }
#else
    g_GetAdaptersAddresses = (PFN_GetAdaptersAddresses)GetProcAddress(iphlpapi, "GetAdaptersAddresses");
#endif
    g_GetAdaptersInfo = (PFN_GetAdaptersInfo)GetProcAddress(iphlpapi, "GetAdaptersInfo");
    g_GetIpAddrTable = (PFN_GetIpAddrTable)GetProcAddress(iphlpapi, "GetIpAddrTable");
    g_GetIfEntry = (PFN_GetIfEntry)GetProcAddress(iphlpapi, "GetIfEntry");
    g_GetIgmpList = (PFN_GetIgmpList)GetProcAddress(iphlpapi, "GetIgmpList");
    Emit("ADAPTADDR: INFO functions");
    EmitNamed("GetAdaptersAddresses", g_GetAdaptersAddresses != NULL);
    EmitNamed("GetAdaptersInfo", g_GetAdaptersInfo != NULL);
    EmitNamed("GetIpAddrTable", g_GetIpAddrTable != NULL);
    EmitNamed("GetIfEntry", g_GetIfEntry != NULL);
    EmitNamed("GetIgmpList", g_GetIgmpList != NULL); Emit("\r\n");
    return g_GetAdaptersAddresses != NULL && g_GetAdaptersInfo != NULL && g_GetIpAddrTable != NULL &&
           g_GetIfEntry != NULL;
}

static int RunChecks(void)
{
    ULONG needed, size, status;
    TEST_ADAPTER *list;

    g_heap = GetProcessHeap();
    if (!ResolveFunctions()) {
        Verdict(FALSE, "functions"); Emit(" missing\r\n");
        Emit("ADAPTADDR: RESULT pass=0 fail=1\r\n");
        return 1;
    }
    CollectExpectedAdapters();
    CollectAddressTable();

    CheckErrors();
    CheckInet6();
    needed = CheckSizes();
    list = QueryAdapters(AF_UNSPEC_, 0, &size, &status);
    if (list == NULL) {
        Verdict(FALSE, "query"); EmitNamed("status", status); Emit("\r\n");
    } else {
        DumpAdapters(list);
        CheckLayout(list, size);
        CheckContent(list);
        CheckSkipFlag("skip-unicast", GAA_FLAG_SKIP_UNICAST);
        CheckSkipFlag("skip-multicast", GAA_FLAG_SKIP_MULTICAST);
        CheckSkipFlag("skip-dns", GAA_FLAG_SKIP_DNS_SERVER);
        CheckSkipFlag("skip-friendly-name", GAA_FLAG_SKIP_FRIENDLY_NAME);
        CheckPrefixes();
        CheckInet(size, list);
        Release(list);
    }
    (void)needed;
    Emit("ADAPTADDR: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed); Emit("\r\n");
    return g_failed;
}

void __stdcall start(void)
{
    ExitProcess((UINT)RunChecks());
}
