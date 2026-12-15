/*===========================================================================
  nlaprobe.c -- lab probe (NLAPROBE.EXE): what Windows XP's Network Location
                Awareness namespace (NS_NLA, Winsock 2) answers, call by
                call, so Windows 2000's answers can be made the same.

  Chromium -- Steam's web helper -- asks NS_NLA whether any network is
  connected (WSALookupServiceBegin with dwNameSpace NS_NLA, then one
  WSALookupServiceNext with LUP_RETURN_NAME): no network means "offline"
  (net::ERR_INTERNET_DISCONNECTED, navigator.onLine false). Windows XP serves
  NS_NLA from mswsock.dll and its NLA service; Windows 2000 has no NS_NLA
  provider (WSASERVICE_NOT_FOUND).

  It prints, on the console and COM1 ("NLA:" lines): Chromium's sequence;
  every network with every field of its WSAQUERYSETW and its NLA_BLOB chain,
  with and without LUP_DEEP; the answers to wrong arguments and flags; and
  for comparison the machine's adapters as iphlpapi lists them.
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
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);

#define GENERIC_WRITE   0x40000000UL
#define OPEN_EXISTING   3UL

/*---------------------------------------------------------------------------
  winsock2.h / nspapi.h, the Windows XP layouts.
---------------------------------------------------------------------------*/
typedef struct _GUID { DWORD Data1; WORD Data2; WORD Data3; BYTE Data4[8]; } GUID;
typedef struct _WSAVERSION { DWORD dwVersion; DWORD ecHow; } WSAVERSION;
typedef struct _AFPROTOCOLS { INT iAddressFamily; INT iProtocol; } AFPROTOCOLS;
typedef struct _BLOB { ULONG cbSize; BYTE *pBlobData; } BLOB;
typedef struct _WSAQUERYSETW {
    DWORD        dwSize;
    LPWSTR       lpszServiceInstanceName;
    GUID        *lpServiceClassId;
    WSAVERSION  *lpVersion;
    LPWSTR       lpszComment;
    DWORD        dwNameSpace;
    GUID        *lpNSProviderId;
    LPWSTR       lpszContext;
    DWORD        dwNumberOfProtocols;
    AFPROTOCOLS *lpafpProtocols;
    LPWSTR       lpszQueryString;
    DWORD        dwNumberOfCsAddrs;
    PVOID        lpcsaBuffer;
    DWORD        dwOutputFlags;
    BLOB        *lpBlob;
} WSAQUERYSETW;

typedef struct _WSADATA { WORD wVersion; WORD wHighVersion; char szDescription[257];
                          char szSystemStatus[129]; unsigned short iMaxSockets; unsigned short iMaxUdpDg;
                          char *lpVendorInfo; } WSADATA;

typedef struct _WSAOVERLAPPED { ULONG_PTR Internal; ULONG_PTR InternalHigh; DWORD Offset; DWORD OffsetHigh;
                                HANDLE hEvent; } WSAOVERLAPPED;
typedef struct _WSACOMPLETION { DWORD Type; union { struct { HANDLE hWnd; UINT uMsg; ULONG_PTR context; }
                                WindowMessage; struct { WSAOVERLAPPED *lpOverlapped; } Event; } Parameters; }
        WSACOMPLETION;
#define NSP_NOTIFY_EVENT        2

#define NS_NLA                  15
#define LUP_DEEP                0x0001
#define LUP_CONTAINERS          0x0002
#define LUP_NOCONTAINERS        0x0004
#define LUP_RETURN_NAME         0x0010
#define LUP_RETURN_TYPE         0x0020
#define LUP_RETURN_VERSION      0x0040
#define LUP_RETURN_COMMENT      0x0080
#define LUP_RETURN_ADDR         0x0100
#define LUP_RETURN_BLOB         0x0200
#define LUP_RETURN_ALIASES      0x0400
#define LUP_RETURN_QUERY_STRING 0x0800
#define LUP_RETURN_ALL          0x0FF0
#define LUP_FLUSHCACHE          0x1000
#define LUP_FLUSHPREVIOUS       0x2000
#define SIO_NSP_NOTIFY_CHANGE   0x88000019UL

typedef int (WINAPI *PFN_WSAStartup)(WORD, WSADATA *);
typedef int (WINAPI *PFN_WSAGetLastError)(void);
typedef int (WINAPI *PFN_WSALookupServiceBeginW)(WSAQUERYSETW *, DWORD, HANDLE *);
typedef int (WINAPI *PFN_WSALookupServiceNextW)(HANDLE, DWORD, DWORD *, WSAQUERYSETW *);
typedef int (WINAPI *PFN_WSALookupServiceEnd)(HANDLE);
typedef int (WINAPI *PFN_WSANSPIoctl)(HANDLE, DWORD, PVOID, DWORD, PVOID, DWORD, DWORD *, WSACOMPLETION *);

static PFN_WSAGetLastError        g_lastError;
static PFN_WSALookupServiceBeginW g_begin;
static PFN_WSALookupServiceNextW  g_next;
static PFN_WSALookupServiceEnd    g_end;
static PFN_WSANSPIoctl            g_ioctl;

/* {0x37e515,0xb5c9,0x4a43,{0xba,0xda,0x8b,0x48,0xa8,0x7a,0xd2,0x39}} */
static GUID kNlaServiceClass = { 0x0037e515, 0xb5c9, 0x4a43, { 0xba,0xda,0x8b,0x48,0xa8,0x7a,0xd2,0x39 } };
static GUID kOtherServiceClass = { 0x12345678, 0x1234, 0x1234, { 1,2,3,4,5,6,7,8 } };

/*---------------------------------------------------------------------------
  Output: console + COM1 (see aesprovtest.c).
---------------------------------------------------------------------------*/
static char  g_line[512];
static DWORD g_lineLength;

static void FlushLine(void)
{
    static const WCHAR port[] = { 'C','O','M','1', 0 };
    HANDLE handle = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    WriteFile(GetStdHandle((DWORD)-11), g_line, g_lineLength, &written, NULL);
    for (attempt = 0; attempt < 25 && handle == INVALID_HANDLE_VALUE; attempt++) {
        handle = CreateFileW(port, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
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

static void OutDec(DWORD value)
{
    char text[12];
    int at = 11;
    text[at] = 0;
    do { text[--at] = (char)('0' + value % 10); value /= 10; } while (value);
    Out(text + at);
}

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

static void OutAscii(const char *text, DWORD maximum)
{
    char narrow[2];
    DWORD i;
    narrow[1] = 0;
    Out("\"");
    for (i = 0; i < maximum && text[i]; i++) {
        narrow[0] = (text[i] >= 0x20 && text[i] < 0x7F) ? text[i] : '?';
        Out(narrow);
    }
    Out("\"");
}

static void OutGuid(const GUID *guid)
{
    int i;
    if (guid == NULL) { Out("(null)"); return; }
    OutHex(guid->Data1); Out("-"); OutHex(guid->Data2); Out("-"); OutHex(guid->Data3); Out("-");
    for (i = 0; i < 8; i++) { OutHex(guid->Data4[i]); if (i < 7) Out(","); }
}

/*---------------------------------------------------------------------------
  The probes.
---------------------------------------------------------------------------*/
static BYTE g_result[65536];

static void ShowBlobChain(const BLOB *blob)
{
    const BYTE *chain;
    DWORD offset = 0, guard = 0;
    if (blob == NULL) { Out("NLA:     blob (null)\r\n"); return; }
    Out("NLA:     blob size="); OutDec(blob->cbSize); Out("\r\n");
    chain = blob->pBlobData;
    if (chain == NULL) return;
    for (;;) {
        const DWORD *header = (const DWORD *)(chain + offset);
        DWORD type = header[0], size = header[1], next = header[2];
        Out("NLA:       at "); OutDec(offset); Out(" type="); OutDec(type); Out(" size="); OutDec(size);
        Out(" next="); OutDec(next);
        if (type == 1) {               /* NLA_INTERFACE */
            Out(" ifType="); OutDec(header[3]); Out(" speed="); OutDec(header[4]); Out(" adapter=");
            OutAscii((const char *)(header + 5), size > 20 ? size - 20 : 0);
        } else if (type == 3) {        /* NLA_CONNECTIVITY */
            Out(" connectivity="); OutDec(header[3]); Out(" internet="); OutDec(header[4]);
        } else if (type == 4) {        /* NLA_ICS */
            Out(" icsSpeed="); OutDec(header[3]); Out(" icsType="); OutDec(header[4]); Out(" icsState=");
            OutDec(header[5]); Out(" machine="); OutWide((const WCHAR *)(header + 6));
        } else if (type == 2) {        /* NLA_802_1X_LOCATION */
            Out(" information="); OutAscii((const char *)(header + 3), size > 12 ? size - 12 : 0);
        }
        Out("\r\n");
        if (next == 0 || ++guard > 16) break;
        offset += next;
    }
}

static void ShowQuerySet(const WSAQUERYSETW *set, DWORD length)
{
    DWORD i;
    Out("NLA:   length="); OutDec(length); Out(" dwSize="); OutDec(set->dwSize); Out(" ns="); OutDec(set->dwNameSpace);
    Out(" outputFlags="); OutHex(set->dwOutputFlags); Out("\r\n");
    Out("NLA:     name="); OutWide(set->lpszServiceInstanceName); Out("\r\n");
    Out("NLA:     comment="); OutWide(set->lpszComment); Out("\r\n");
    Out("NLA:     class="); OutGuid(set->lpServiceClassId); Out(" provider="); OutGuid(set->lpNSProviderId); Out("\r\n");
    Out("NLA:     version="); if (set->lpVersion) { OutHex(set->lpVersion->dwVersion); Out("/"); OutDec(set->lpVersion->ecHow); }
    else Out("(null)");
    Out(" context="); OutWide(set->lpszContext); Out(" query="); OutWide(set->lpszQueryString);
    Out(" protocols="); OutDec(set->dwNumberOfProtocols); Out(" csaddrs="); OutDec(set->dwNumberOfCsAddrs);
    if (set->lpafpProtocols) for (i = 0; i < set->dwNumberOfProtocols; i++) {
        Out(" ["); OutDec((DWORD)set->lpafpProtocols[i].iAddressFamily); Out(","); OutDec((DWORD)set->lpafpProtocols[i].iProtocol); Out("]");
    }
    Out("\r\n");
    ShowBlobChain(set->lpBlob);
}

static int Begin(DWORD querySize, GUID *serviceClass, DWORD flags, HANDLE *lookup)
{
    WSAQUERYSETW query;
    BYTE *bytes = (BYTE *)&query;
    DWORD i;
    int rc;
    for (i = 0; i < sizeof(query); i++) bytes[i] = 0;
    query.dwSize = querySize;
    query.dwNameSpace = NS_NLA;
    query.lpServiceClassId = serviceClass;
    *lookup = NULL;
    rc = g_begin(&query, flags, lookup);
    return rc == 0 ? 0 : g_lastError();
}

static void ListAll(const char *title, DWORD beginFlags, DWORD nextFlags)
{
    HANDLE lookup;
    int error, count = 0;
    Out("NLA: == "); Out(title); Out(" begin="); OutHex(beginFlags); Out(" next="); OutHex(nextFlags); Out("\r\n");
    error = Begin(sizeof(WSAQUERYSETW), NULL, beginFlags, &lookup);
    Out("NLA:   begin error="); OutDec((DWORD)error); Out("\r\n");
    if (error != 0) return;
    for (;;) {
        DWORD length = sizeof(g_result);
        WSAQUERYSETW *set = (WSAQUERYSETW *)g_result;
        set->dwSize = sizeof(WSAQUERYSETW);
        if (g_next(lookup, nextFlags, &length, set) != 0) {
            error = g_lastError();
            Out("NLA:   next error="); OutDec((DWORD)error); Out(" length="); OutDec(length); Out("\r\n");
            break;
        }
        ShowQuerySet(set, length);
        if (++count > 32) break;
    }
    Out("NLA:   end rc="); OutDec((DWORD)g_end(lookup)); Out("\r\n");
}

static void ChromiumSequence(void)
{
    HANDLE lookup;
    char buffer[sizeof(WSAQUERYSETW) + 256];
    DWORD length = sizeof(buffer);
    int error, rc;
    DWORD i;
    for (i = 0; i < sizeof(buffer); i++) buffer[i] = 0;
    Out("NLA: == Chromium's sequence\r\n");
    error = Begin(sizeof(WSAQUERYSETW), NULL, LUP_RETURN_ALL, &lookup);
    Out("NLA:   begin error="); OutDec((DWORD)error); Out("\r\n");
    if (error != 0) { Out("NLA:   verdict CONNECTION_UNKNOWN (begin failed)\r\n"); return; }
    ((WSAQUERYSETW *)buffer)->dwSize = sizeof(WSAQUERYSETW);
    rc = g_next(lookup, LUP_RETURN_NAME, &length, (WSAQUERYSETW *)buffer);
    error = rc == 0 ? 0 : g_lastError();
    Out("NLA:   next error="); OutDec((DWORD)error); Out(" length="); OutDec(length);
    if (rc == 0) { Out(" name="); OutWide(((WSAQUERYSETW *)buffer)->lpszServiceInstanceName); }
    Out("\r\n");
    Out("NLA:   verdict ");
    Out(rc == 0 || error == 10014 ? "connected" : (error == 10110 || error == 10102) ? "CONNECTION_NONE" : "other");
    Out("\r\n");
    Out("NLA:   end rc="); OutDec((DWORD)g_end(lookup)); Out("\r\n");
}

static void ArgumentProbes(void)
{
    HANDLE lookup;
    int error;
    DWORD length;
    static const struct { const char *name; DWORD flags; } kFlags[] = {
        { "LUP_RETURN_NAME", LUP_RETURN_NAME }, { "LUP_RETURN_COMMENT", LUP_RETURN_COMMENT },
        { "LUP_RETURN_BLOB", LUP_RETURN_BLOB }, { "LUP_RETURN_TYPE", LUP_RETURN_TYPE },
        { "LUP_RETURN_VERSION", LUP_RETURN_VERSION }, { "LUP_RETURN_ADDR", LUP_RETURN_ADDR },
        { "LUP_RETURN_ALIASES", LUP_RETURN_ALIASES }, { "LUP_RETURN_QUERY_STRING", LUP_RETURN_QUERY_STRING },
        { "LUP_DEEP|ALL", LUP_DEEP | LUP_RETURN_ALL }, { "LUP_CONTAINERS", LUP_CONTAINERS | LUP_RETURN_ALL },
        { "LUP_NOCONTAINERS", LUP_NOCONTAINERS | LUP_RETURN_ALL }, { "LUP_FLUSHCACHE", LUP_FLUSHCACHE | LUP_RETURN_ALL },
        { "LUP_FLUSHPREVIOUS", LUP_FLUSHPREVIOUS | LUP_RETURN_ALL }, { "0", 0 },
        { "0x10000", 0x10000 | LUP_RETURN_ALL }, { "LUP_RES_SERVICE", 0x8000 | LUP_RETURN_ALL },
    };
    DWORD i;
    Out("NLA: == arguments\r\n");
    error = Begin(sizeof(WSAQUERYSETW) - 4, NULL, LUP_RETURN_ALL, &lookup);
    Out("NLA:   begin dwSize-4 error="); OutDec((DWORD)error); Out("\r\n"); if (error == 0) g_end(lookup);
    error = Begin(sizeof(WSAQUERYSETW), &kNlaServiceClass, LUP_RETURN_ALL, &lookup);
    Out("NLA:   begin NLA class error="); OutDec((DWORD)error); Out("\r\n"); if (error == 0) g_end(lookup);
    error = Begin(sizeof(WSAQUERYSETW), &kOtherServiceClass, LUP_RETURN_ALL, &lookup);
    Out("NLA:   begin other class error="); OutDec((DWORD)error); Out("\r\n"); if (error == 0) g_end(lookup);
    for (i = 0; i < sizeof(kFlags) / sizeof(kFlags[0]); i++) {
        error = Begin(sizeof(WSAQUERYSETW), NULL, kFlags[i].flags, &lookup);
        Out("NLA:   begin "); Out(kFlags[i].name); Out(" error="); OutDec((DWORD)error);
        if (error == 0) {
            WSAQUERYSETW *set = (WSAQUERYSETW *)g_result;
            int rc;
            length = sizeof(g_result);
            set->dwSize = sizeof(WSAQUERYSETW);
            rc = g_next(lookup, 0, &length, set);
            Out(" next(0) error="); OutDec(rc == 0 ? 0 : (DWORD)g_lastError());
            if (rc == 0) {
                Out(" name="); Out(set->lpszServiceInstanceName ? "y" : "n");
                Out(" comment="); Out(set->lpszComment ? "y" : "n");
                Out(" blob="); Out(set->lpBlob ? "y" : "n");
                Out(" class="); Out(set->lpServiceClassId ? "y" : "n");
                Out(" version="); Out(set->lpVersion ? "y" : "n");
            }
            g_end(lookup);
        }
        Out("\r\n");
    }
    /* A buffer only as big as the structure, and a NULL length. */
    error = Begin(sizeof(WSAQUERYSETW), NULL, LUP_RETURN_ALL, &lookup);
    if (error == 0) {
        WSAQUERYSETW *set = (WSAQUERYSETW *)g_result;
        int rc;
        length = sizeof(WSAQUERYSETW);
        set->dwSize = sizeof(WSAQUERYSETW);
        rc = g_next(lookup, LUP_RETURN_ALL, &length, set);
        Out("NLA:   next small buffer rc="); OutDec((DWORD)rc); Out(" error="); OutDec(rc == 0 ? 0 : (DWORD)g_lastError());
        Out(" length="); OutDec(length); Out("\r\n");
        /* The same network again with the size asked for? */
        length = sizeof(g_result);
        rc = g_next(lookup, LUP_RETURN_ALL, &length, set);
        Out("NLA:   next again rc="); OutDec((DWORD)rc); Out(" error="); OutDec(rc == 0 ? 0 : (DWORD)g_lastError());
        if (rc == 0) { Out(" name="); OutWide(set->lpszServiceInstanceName); }
        Out("\r\n");
        rc = g_next(lookup, LUP_RETURN_ALL, NULL, set);
        Out("NLA:   next NULL length rc="); OutDec((DWORD)rc); Out(" error="); OutDec(rc == 0 ? 0 : (DWORD)g_lastError()); Out("\r\n");
        Out("NLA:   end rc="); OutDec((DWORD)g_end(lookup)); Out("\r\n");
        Out("NLA:   end again rc="); OutDec((DWORD)g_end(lookup)); Out(" error="); OutDec((DWORD)g_lastError()); Out("\r\n");
    }
}

static void NotifyProbe(void)
{
    HANDLE lookup, event;
    WSAOVERLAPPED overlapped;
    WSACOMPLETION completion;
    DWORD bytes = 0, i;
    int error, rc;
    Out("NLA: == SIO_NSP_NOTIFY_CHANGE\r\n");
    if (g_ioctl == NULL) { Out("NLA:   no WSANSPIoctl\r\n"); return; }
    error = Begin(sizeof(WSAQUERYSETW), NULL, LUP_RETURN_ALL, &lookup);
    Out("NLA:   begin error="); OutDec((DWORD)error); Out("\r\n");
    if (error != 0) return;
    event = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (i = 0; i < sizeof(overlapped); i++) ((BYTE *)&overlapped)[i] = 0;
    overlapped.hEvent = event;
    completion.Type = NSP_NOTIFY_EVENT;
    completion.Parameters.Event.lpOverlapped = &overlapped;
    rc = g_ioctl(lookup, SIO_NSP_NOTIFY_CHANGE, NULL, 0, NULL, 0, &bytes, &completion);
    Out("NLA:   ioctl (event) rc="); OutDec((DWORD)rc); Out(" error="); OutDec(rc == 0 ? 0 : (DWORD)g_lastError()); Out("\r\n");
    Out("NLA:   wait 2 s -> "); OutHex(WaitForSingleObject(event, 2000)); Out(" internal="); OutHex((DWORD)overlapped.Internal); Out("\r\n");
    Out("NLA:   end rc="); OutDec((DWORD)g_end(lookup)); Out("\r\n");
    Out("NLA:   wait after end -> "); OutHex(WaitForSingleObject(event, 2000)); Out(" internal="); OutHex((DWORD)overlapped.Internal); Out("\r\n");
    /* Synchronous form on a fresh lookup: NULL completion (would block?) is
       not tried -- it could wait for a network change forever. */
    rc = g_ioctl(NULL, SIO_NSP_NOTIFY_CHANGE, NULL, 0, NULL, 0, &bytes, &completion);
    Out("NLA:   ioctl NULL handle rc="); OutDec((DWORD)rc); Out(" error="); OutDec(rc == 0 ? 0 : (DWORD)g_lastError()); Out("\r\n");
    CloseHandle(event);
}

/* The machine's adapters as iphlpapi lists them (name, IP, mask, gateway, type). */
typedef struct _IP_ADDR_STRING { struct _IP_ADDR_STRING *Next; char IpAddress[16]; char IpMask[16]; DWORD Context; } IP_ADDR_STRING;
typedef struct _IP_ADAPTER_INFO {
    struct _IP_ADAPTER_INFO *Next; DWORD ComboIndex; char AdapterName[260]; char Description[132];
    UINT AddressLength; BYTE Address[8]; DWORD Index; UINT Type; UINT DhcpEnabled; PVOID CurrentIpAddress;
    IP_ADDR_STRING IpAddressList; IP_ADDR_STRING GatewayList; IP_ADDR_STRING DhcpServer; BOOL HaveWins;
    IP_ADDR_STRING PrimaryWinsServer; IP_ADDR_STRING SecondaryWinsServer; long LeaseObtained; long LeaseExpires;
} IP_ADAPTER_INFO;
typedef DWORD (WINAPI *PFN_GetAdaptersInfo)(IP_ADAPTER_INFO *, ULONG *);

static void ShowAdapters(void)
{
    static const WCHAR iphlpapiName[] = { 'i','p','h','l','p','a','p','i','.','d','l','l', 0 };
    static BYTE buffer[16384];
    HMODULE iphlpapi = LoadLibraryW(iphlpapiName);
    PFN_GetAdaptersInfo getAdaptersInfo = iphlpapi ? (PFN_GetAdaptersInfo)GetProcAddress(iphlpapi, "GetAdaptersInfo") : NULL;
    ULONG size = sizeof(buffer);
    IP_ADAPTER_INFO *adapter;
    DWORD rc;
    Out("NLA: == adapters (GetAdaptersInfo)\r\n");
    if (getAdaptersInfo == NULL) return;
    rc = getAdaptersInfo((IP_ADAPTER_INFO *)buffer, &size);
    Out("NLA:   rc="); OutDec(rc); Out("\r\n");
    if (rc != 0) return;
    for (adapter = (IP_ADAPTER_INFO *)buffer; adapter; adapter = adapter->Next) {
        Out("NLA:   "); OutAscii(adapter->AdapterName, 260); Out(" index="); OutDec(adapter->Index);
        Out(" type="); OutDec(adapter->Type); Out(" ip="); OutAscii(adapter->IpAddressList.IpAddress, 16);
        Out(" mask="); OutAscii(adapter->IpAddressList.IpMask, 16); Out(" gw="); OutAscii(adapter->GatewayList.IpAddress, 16);
        Out(" dhcp="); OutDec(adapter->DhcpEnabled); Out(" wins="); OutDec((DWORD)adapter->HaveWins); Out("\r\n");
    }
}

void start(void)
{
    static const WCHAR ws2Name[] = { 'w','s','2','_','3','2','.','d','l','l', 0 };
    WSADATA data;
    HMODULE ws2 = LoadLibraryW(ws2Name);
    PFN_WSAStartup startup;
    Out("NLA: START Network Location Awareness namespace probe\r\n");
    if (ws2 == NULL) { Out("NLA: no ws2_32\r\n"); ExitProcess(1); }
    startup = (PFN_WSAStartup)GetProcAddress(ws2, "WSAStartup");
    g_lastError = (PFN_WSAGetLastError)GetProcAddress(ws2, "WSAGetLastError");
    g_begin = (PFN_WSALookupServiceBeginW)GetProcAddress(ws2, "WSALookupServiceBeginW");
    g_next = (PFN_WSALookupServiceNextW)GetProcAddress(ws2, "WSALookupServiceNextW");
    g_end = (PFN_WSALookupServiceEnd)GetProcAddress(ws2, "WSALookupServiceEnd");
    g_ioctl = (PFN_WSANSPIoctl)GetProcAddress(ws2, "WSANSPIoctl");
    Out("NLA: WSAStartup="); OutDec((DWORD)startup(0x0202, &data)); Out(" WSANSPIoctl="); Out(g_ioctl ? "yes" : "no"); Out("\r\n");
    ShowAdapters();
    ChromiumSequence();
    ListAll("all networks", LUP_RETURN_ALL, LUP_RETURN_ALL);
    ListAll("all networks, deep", LUP_DEEP | LUP_RETURN_ALL, LUP_RETURN_ALL);
    ArgumentProbes();
    NotifyProbe();
    Out("NLA: DONE\r\n");
    ExitProcess(0);
}
