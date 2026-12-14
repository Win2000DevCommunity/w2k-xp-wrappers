/*===========================================================================
  addrinfotest.c -- on-target test of Windows XP's getaddrinfo / GetAddrInfoW,
                    freeaddrinfo and getnameinfo / GetNameInfoW (Windows 2000
                    + ExWrapper: ExWsock behind the augmented ws2_32.dll;
                    Windows XP SP3: ws2_32's own).

  The expectations follow Windows XP's rules and, where a value depends on
  the machine (the services database, the name space providers), are taken
  from the machine itself: the port and protocol of a service from
  getservbyname, the error of an unknown one from getservbyname's own
  error. Lookups through the DNS name space provider (names, reverse
  lookups) are recorded as INFO lines, with verdicts only on what Windows XP
  guarantees about them. One "ADDRINFO: PASS|FAIL <check> ..." line per check
  on the console and COM1, "ADDRINFO: RESULT pass=<n> fail=<m>" at the end
  (the exit code is the number of failures):

    not-started        before WSAStartup: WSANOTINITIALISED, *res untouched;
    errors             no node and no service, hints with fields that must be
                       zero, AI_CANONNAME without a node, an unknown family
                       or socket type: the Winsock code, also as the last
                       error;
    numeric            a literal: one node, AI_NUMERICHOST set, the hints'
                       socket type and protocol (0 when absent), the port;
    numeric-forms      Windows XP's IPv4 literals with AI_NUMERICHOST: short
                       forms, octal, hexadecimal, a 32-bit number; junk,
                       "08", an octet over 255, a space: EAI_NONAME;
    numeric-short      "127.1" without AI_NUMERICHOST is no literal (Windows
                       XP wants three dots): looked up, never AI_NUMERICHOST;
    service-*          a number, a name both protocols know, one only TCP
                       knows (the socket type becomes SOCK_STREAM), one only
                       UDP knows (SOCK_DGRAM), an unknown one, "-1";
    no-node            the loopback or (AI_PASSIVE) unspecified address;
                       AF_INET6 asked for: ::1 even without an IPv6 stack;
    canonname-numeric  AI_CANONNAME for a literal: its numeric text;
    inet6-numeric      an IPv4 literal with AF_INET6 and AI_NUMERICHOST:
                       EAI_NONAME;
    ipv6-literal-name  "fe80--1s4.ipv6-literal.net": fe80::1, scope 4;
    lookup-localhost   "localhost" through the name space provider:
                       127.0.0.1, ai_flags 0;
    nameinfo-*         numeric host and service, a service name, the errors
                       (no address, unknown family, short length, a host
                       buffer too small), the ANSI form's own buffer;
    wide               GetAddrInfoW and GetNameInfoW as the ANSI forms.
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
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);

typedef struct {
    WORD wVersion, wHighVersion; char szDescription[257]; char szSystemStatus[129];
    unsigned short iMaxSockets, iMaxUdpDg; char *lpVendorInfo;
} TEST_WSADATA;
typedef struct { char *s_name; char **s_aliases; SHORT s_port; char *s_proto; } TEST_SERVENT;

__declspec(dllimport) int    WINAPI WSAStartup(WORD, TEST_WSADATA *);
__declspec(dllimport) int    WINAPI WSACleanup(void);
__declspec(dllimport) int    WINAPI WSAGetLastError(void);
__declspec(dllimport) void   WINAPI WSASetLastError(int);
__declspec(dllimport) int    WINAPI gethostname(char *, int);
__declspec(dllimport) TEST_SERVENT * WINAPI getservbyname(const char *, const char *);
__declspec(dllimport) TEST_SERVENT * WINAPI getservbyport(int, const char *);
__declspec(dllimport) USHORT WINAPI htons(USHORT);

#define AF_UNSPEC_  0
#define AF_INET_    2
#define AF_INET6_   23
#define SOCK_STREAM_ 1
#define SOCK_DGRAM_  2
#define IPPROTO_TCP_ 6

#define AI_PASSIVE_     0x01
#define AI_CANONNAME_   0x02
#define AI_NUMERICHOST_ 0x04
#define NI_NOFQDN_      0x01
#define NI_NUMERICHOST_ 0x02
#define NI_NAMEREQD_    0x04
#define NI_NUMERICSERV_ 0x08
#define NI_DGRAM_       0x10

#define WSAEFAULT_          10014
#define WSAEINVAL_          10022
#define WSAESOCKTNOSUPPORT_ 10044
#define WSAEAFNOSUPPORT_    10047
#define WSANOTINITIALISED_  10093
#define WSATYPE_NOT_FOUND_  10109
#define WSAHOST_NOT_FOUND_  11001
#define WSANO_RECOVERY_     11003
#define WSANO_DATA_         11004

typedef struct _TEST_ADDRINFO {
    int    ai_flags, ai_family, ai_socktype, ai_protocol;
    SIZE_T ai_addrlen;
    PVOID  ai_canonname;
    PVOID  ai_addr;
    struct _TEST_ADDRINFO *ai_next;
} TEST_ADDRINFO;

typedef struct { SHORT sin_family; USHORT sin_port; ULONG sin_addr; BYTE sin_zero[8]; } TEST_SOCKADDR_IN;
typedef struct { SHORT sin6_family; USHORT sin6_port; ULONG sin6_flowinfo; BYTE sin6_addr[16];
                 ULONG sin6_scope_id; } TEST_SOCKADDR_IN6;

typedef int  (WINAPI *PFN_getaddrinfo)(const char *, const char *, const TEST_ADDRINFO *, TEST_ADDRINFO **);
typedef int  (WINAPI *PFN_GetAddrInfoW)(const WCHAR *, const WCHAR *, const TEST_ADDRINFO *, TEST_ADDRINFO **);
typedef void (WINAPI *PFN_freeaddrinfo)(TEST_ADDRINFO *);
typedef int  (WINAPI *PFN_getnameinfo)(const void *, int, char *, DWORD, char *, DWORD, int);
typedef int  (WINAPI *PFN_GetNameInfoW)(const void *, int, WCHAR *, DWORD, WCHAR *, DWORD, int);

static PFN_getaddrinfo  g_getaddrinfo;
static PFN_GetAddrInfoW g_GetAddrInfoW;
static PFN_freeaddrinfo g_freeaddrinfo, g_FreeAddrInfoW;
static PFN_getnameinfo  g_getnameinfo;
static PFN_GetNameInfoW g_GetNameInfoW;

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

static void EmitNamed(const char *name, DWORD value)
{
    Emit(" "); Emit(name); Emit("="); EmitDecimal(value);
}

static void EmitQuoted(const char *text)
{
    char safe[2];
    safe[1] = 0;
    Emit("\"");
    if (text == NULL) { Emit("(null)\""); return; }
    for (; *text != 0; text++) {
        safe[0] = (*text >= 0x20 && *text < 0x7F) ? *text : '?';
        Emit(safe);
    }
    Emit("\"");
}

static void EmitQuotedWide(const WCHAR *text)
{
    char safe[2];
    safe[1] = 0;
    Emit("\"");
    if (text == NULL) { Emit("(null)\""); return; }
    for (; *text != 0; text++) {
        safe[0] = (*text >= 0x20 && *text < 0x7F) ? (char)*text : '?';
        Emit(safe);
    }
    Emit("\"");
}

static void EmitIpv4(ULONG networkOrder)
{
    const BYTE *octet = (const BYTE *)&networkOrder;
    int i;
    for (i = 0; i < 4; i++) { if (i != 0) Emit("."); EmitDecimal(octet[i]); }
}

static void Verdict(BOOL passed, const char *check)
{
    Emit(passed ? "ADDRINFO: PASS " : "ADDRINFO: FAIL ");
    Emit(check);
    if (passed) g_passed++; else g_failed++;
}

static BOOL AnsiEqual(const char *a, const char *b)
{
    if (a == NULL || b == NULL) return a == b;
    while (*a != 0 && *a == *b) { a++; b++; }
    return *a == *b;
}

static BOOL WideEqualAnsi(const WCHAR *a, const char *b)
{
    if (a == NULL || b == NULL) return (PVOID)a == (PVOID)b;
    while (*a != 0 && *a == (WCHAR)(BYTE)*b) { a++; b++; }
    return *a == (WCHAR)(BYTE)*b;
}

static void Zero(void *memory, DWORD bytes)
{
    BYTE *at = (BYTE *)memory;
    while (bytes-- != 0) *at++ = 0;
}

static ULONG Ipv4(BYTE a, BYTE b, BYTE c, BYTE d)
{
    return (ULONG)a | ((ULONG)b << 8) | ((ULONG)c << 16) | ((ULONG)d << 24);
}

static void Hints(TEST_ADDRINFO *hints, int flags, int family, int socketType, int protocol)
{
    Zero(hints, sizeof(*hints));
    hints->ai_flags = flags;
    hints->ai_family = family;
    hints->ai_socktype = socketType;
    hints->ai_protocol = protocol;
}

static DWORD CountNodes(const TEST_ADDRINFO *list)
{
    DWORD count = 0;
    for (; list != NULL; list = list->ai_next) count++;
    return count;
}

/* Is `node` one AF_INET node with these values? */
static BOOL IsIpv4Node(const TEST_ADDRINFO *node, int flags, int socketType, int protocol, ULONG address,
                       USHORT hostPort)
{
    const TEST_SOCKADDR_IN *sa;
    if (node == NULL || node->ai_family != AF_INET_ || node->ai_addrlen != sizeof(TEST_SOCKADDR_IN) ||
        node->ai_addr == NULL)
        return FALSE;
    sa = (const TEST_SOCKADDR_IN *)node->ai_addr;
    return node->ai_flags == flags && node->ai_socktype == socketType && node->ai_protocol == protocol &&
           sa->sin_family == AF_INET_ && sa->sin_addr == address && sa->sin_port == htons(hostPort);
}

static void EmitNode(const char *label, const TEST_ADDRINFO *node)
{
    Emit("ADDRINFO: INFO   "); Emit(label);
    EmitNamed("flags", (DWORD)node->ai_flags); EmitNamed("family", (DWORD)node->ai_family);
    EmitNamed("socktype", (DWORD)node->ai_socktype); EmitNamed("protocol", (DWORD)node->ai_protocol);
    EmitNamed("addrlen", (DWORD)node->ai_addrlen);
    if (node->ai_family == AF_INET_ && node->ai_addr != NULL) {
        const TEST_SOCKADDR_IN *sa = (const TEST_SOCKADDR_IN *)node->ai_addr;
        Emit(" address="); EmitIpv4(sa->sin_addr); EmitNamed("port", htons(sa->sin_port));
    } else if (node->ai_family == AF_INET6_ && node->ai_addr != NULL) {
        const TEST_SOCKADDR_IN6 *sa = (const TEST_SOCKADDR_IN6 *)node->ai_addr;
        EmitNamed("port", htons(sa->sin6_port)); EmitNamed("scope", sa->sin6_scope_id);
        EmitNamed("last-byte", sa->sin6_addr[15]);
    }
    Emit(" canonname="); EmitQuoted((const char *)node->ai_canonname);
    Emit("\r\n");
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static void CheckNotStarted(void)
{
    TEST_ADDRINFO *result = (TEST_ADDRINFO *)(ULONG_PTR)0x1234, *wideResult = (TEST_ADDRINFO *)(ULONG_PTR)0x1234;
    static const WCHAR loopbackWide[] = { '1','2','7','.','0','.','0','.','1', 0 };
    TEST_SOCKADDR_IN address;
    char host[64];
    int ansi = g_getaddrinfo("127.0.0.1", NULL, NULL, &result);
    int wide = g_GetAddrInfoW(loopbackWide, NULL, NULL, &wideResult);
    int nameInfo;
    Zero(&address, sizeof(address));
    address.sin_family = AF_INET_;
    address.sin_addr = Ipv4(127, 0, 0, 1);
    nameInfo = g_getnameinfo(&address, sizeof(address), host, sizeof(host), NULL, 0, NI_NUMERICHOST_);
    Verdict(ansi == WSANOTINITIALISED_ && wide == WSANOTINITIALISED_ && nameInfo == WSANOTINITIALISED_ &&
            result == (TEST_ADDRINFO *)(ULONG_PTR)0x1234 && wideResult == (TEST_ADDRINFO *)(ULONG_PTR)0x1234,
            "not-started");
    EmitNamed("getaddrinfo", (DWORD)ansi); EmitNamed("GetAddrInfoW", (DWORD)wide);
    EmitNamed("getnameinfo", (DWORD)nameInfo);
    EmitNamed("res-untouched", result == (TEST_ADDRINFO *)(ULONG_PTR)0x1234); Emit("\r\n");
}

/* One error case: the return value, the last error and *res. */
static BOOL ExpectError(const char *node, const char *service, const TEST_ADDRINFO *hints, int expected,
                        int *got)
{
    TEST_ADDRINFO *result = (TEST_ADDRINFO *)(ULONG_PTR)0x1234;
    int status;
    WSASetLastError(0x5A5A);
    status = g_getaddrinfo(node, service, hints, &result);
    *got = status;
    return status == expected && WSAGetLastError() == expected && result == NULL;
}

static void CheckErrors(void)
{
    TEST_ADDRINFO hints;
    int noNames, badHints, canonNoNode, badFamily, badSocketType, negativeSocketType;
    BOOL ok;
    ok = ExpectError(NULL, NULL, NULL, WSAHOST_NOT_FOUND_, &noNames);
    Hints(&hints, 0, AF_UNSPEC_, 0, 0); hints.ai_addrlen = 1;
    ok = ExpectError("127.0.0.1", NULL, &hints, WSANO_RECOVERY_, &badHints) && ok;
    Hints(&hints, AI_CANONNAME_, AF_UNSPEC_, 0, 0);
    ok = ExpectError(NULL, "80", &hints, WSAEINVAL_, &canonNoNode) && ok;
    Hints(&hints, 0, 5, 0, 0);
    ok = ExpectError("127.0.0.1", NULL, &hints, WSAEAFNOSUPPORT_, &badFamily) && ok;
    Hints(&hints, 0, AF_UNSPEC_, 4, 0);
    ok = ExpectError("127.0.0.1", NULL, &hints, WSAESOCKTNOSUPPORT_, &badSocketType) && ok;
    Hints(&hints, 0, AF_UNSPEC_, -1, 0);
    ok = ExpectError("127.0.0.1", NULL, &hints, WSAESOCKTNOSUPPORT_, &negativeSocketType) && ok;
    Verdict(ok, "errors");
    EmitNamed("no-names", (DWORD)noNames); EmitNamed("hint-addrlen", (DWORD)badHints);
    EmitNamed("canonname-no-node", (DWORD)canonNoNode); EmitNamed("family-5", (DWORD)badFamily);
    EmitNamed("socktype-4", (DWORD)badSocketType); EmitNamed("socktype-minus-1", (DWORD)negativeSocketType);
    Emit("\r\n");
}

static void CheckNumeric(void)
{
    TEST_ADDRINFO hints, *result = NULL, *hinted = NULL;
    int plain = g_getaddrinfo("127.0.0.1", NULL, NULL, &result);
    int withHints;
    BOOL ok = plain == 0 && CountNodes(result) == 1 &&
              IsIpv4Node(result, AI_NUMERICHOST_, 0, 0, Ipv4(127, 0, 0, 1), 0) && result->ai_canonname == NULL;
    Hints(&hints, 0, AF_INET_, SOCK_STREAM_, IPPROTO_TCP_);
    withHints = g_getaddrinfo("10.1.2.3", "8080", &hints, &hinted);
    ok = ok && withHints == 0 && CountNodes(hinted) == 1 &&
         IsIpv4Node(hinted, AI_NUMERICHOST_, SOCK_STREAM_, IPPROTO_TCP_, Ipv4(10, 1, 2, 3), 8080);
    Verdict(ok, "numeric");
    EmitNamed("plain", (DWORD)plain); EmitNamed("hinted", (DWORD)withHints); Emit("\r\n");
    if (result != NULL) EmitNode("127.0.0.1", result);
    if (hinted != NULL) EmitNode("10.1.2.3:8080", hinted);
    g_freeaddrinfo(result);
    g_freeaddrinfo(hinted);
}

static void CheckNumericForms(void)
{
    static const struct { const char *text; BOOL valid; BYTE a, b, c, d; } forms[] = {
        { "1.2.3",       TRUE,  1, 2, 0, 3 },
        { "0x7f.1",      TRUE,  127, 0, 0, 1 },
        { "010.0.0.1",   TRUE,  8, 0, 0, 1 },
        { "4294967295",  TRUE,  255, 255, 255, 255 },
        { "0",           TRUE,  0, 0, 0, 0 },
        { "1.2.3.4x",    FALSE, 0, 0, 0, 0 },
        { "08.1.1.1",    FALSE, 0, 0, 0, 0 },
        { "1.2.3.256",   FALSE, 0, 0, 0, 0 },
        { " 1.2.3.4",    FALSE, 0, 0, 0, 0 },
        { "1.2.3.4.",    FALSE, 0, 0, 0, 0 },
        { "4294967296",  FALSE, 0, 0, 0, 0 },
        { "",            FALSE, 0, 0, 0, 0 },
    };
    TEST_ADDRINFO hints;
    int i;
    BOOL ok = TRUE;
    Hints(&hints, AI_NUMERICHOST_, AF_UNSPEC_, 0, 0);
    for (i = 0; i < (int)(sizeof(forms) / sizeof(forms[0])); i++) {
        TEST_ADDRINFO *result = NULL;
        int status = g_getaddrinfo(forms[i].text, NULL, &hints, &result);
        BOOL right = forms[i].valid
            ? (status == 0 && CountNodes(result) == 1 &&
               IsIpv4Node(result, AI_NUMERICHOST_, 0, 0, Ipv4(forms[i].a, forms[i].b, forms[i].c, forms[i].d), 0))
            : (status == WSAHOST_NOT_FOUND_ && result == NULL);
        if (!right) {
            ok = FALSE;
            Emit("ADDRINFO: INFO numeric-form "); EmitQuoted(forms[i].text); EmitNamed("status", (DWORD)status);
            Emit("\r\n");
        }
        g_freeaddrinfo(result);
    }
    Verdict(ok, "numeric-forms");
    EmitNamed("cases", (DWORD)(sizeof(forms) / sizeof(forms[0]))); Emit("\r\n");
}

/* "127.1" without AI_NUMERICHOST: no literal for Windows XP's getaddrinfo
   (three dots wanted), so whatever comes back came from the name space
   provider: never marked AI_NUMERICHOST. */
static void CheckNumericShort(void)
{
    TEST_ADDRINFO *result = NULL, *node;
    int status = g_getaddrinfo("127.1", NULL, NULL, &result);
    BOOL ok = TRUE;
    for (node = result; node != NULL; node = node->ai_next) if (node->ai_flags & AI_NUMERICHOST_) ok = FALSE;
    Verdict(ok, "numeric-short");
    EmitNamed("status", (DWORD)status); EmitNamed("nodes", CountNodes(result)); Emit("\r\n");
    for (node = result; node != NULL; node = node->ai_next) EmitNode("127.1", node);
    g_freeaddrinfo(result);
}

/* What Windows XP's ServiceNameLookup makes of a service name on this
   machine: the TCP and UDP ports of the services database. */
static void ExpectedService(const char *name, int hintType, int *socketType, USHORT *networkPort, int *error)
{
    USHORT tcpPort = 0, udpPort = 0;
    int lookupError = 0;
    *socketType = hintType;
    if (hintType != SOCK_DGRAM_) {
        TEST_SERVENT *entry = getservbyname(name, "tcp");
        if (entry != NULL) tcpPort = (USHORT)entry->s_port;
        else lookupError = WSAGetLastError() == WSANO_DATA_ ? WSATYPE_NOT_FOUND_ : WSANO_RECOVERY_;
    }
    if (hintType != SOCK_STREAM_) {
        TEST_SERVENT *entry = getservbyname(name, "udp");
        if (entry != NULL) udpPort = (USHORT)entry->s_port;
        else lookupError = WSAGetLastError() == WSANO_DATA_ ? WSATYPE_NOT_FOUND_ : WSANO_RECOVERY_;
    }
    *networkPort = tcpPort;
    if (tcpPort != udpPort) {
        if (tcpPort != 0) *socketType = SOCK_STREAM_;
        else { *socketType = SOCK_DGRAM_; *networkPort = udpPort; }
    }
    *error = (*networkPort != 0) ? 0 : lookupError;
}

static void CheckService(const char *check, const char *service, int hintType)
{
    TEST_ADDRINFO hints, *result = NULL;
    int expectedType, expectedError, status;
    USHORT expectedPort;
    BOOL ok;
    ExpectedService(service, hintType, &expectedType, &expectedPort, &expectedError);
    Hints(&hints, 0, AF_INET_, hintType, 0);
    status = g_getaddrinfo("127.0.0.1", service, &hints, &result);
    if (expectedError != 0)
        ok = status == expectedError && result == NULL;
    else
        ok = status == 0 && CountNodes(result) == 1 &&
             IsIpv4Node(result, AI_NUMERICHOST_, expectedType, 0, Ipv4(127, 0, 0, 1), htons(expectedPort));
    Verdict(ok, check);
    Emit(" service="); EmitQuoted(service); EmitNamed("status", (DWORD)status);
    EmitNamed("expected-status", (DWORD)expectedError); EmitNamed("expected-port", htons(expectedPort));
    EmitNamed("expected-socktype", (DWORD)expectedType);
    if (result != NULL) {
        const TEST_SOCKADDR_IN *sa = (const TEST_SOCKADDR_IN *)result->ai_addr;
        EmitNamed("port", htons(sa->sin_port)); EmitNamed("socktype", (DWORD)result->ai_socktype);
    }
    Emit("\r\n");
    g_freeaddrinfo(result);
}

static void CheckServiceNumbers(void)
{
    TEST_ADDRINFO *eighty = NULL, *spaced = NULL, *minusOne = NULL;
    int a = g_getaddrinfo("127.0.0.1", "80", NULL, &eighty);
    int b = g_getaddrinfo("127.0.0.1", " 80", NULL, &spaced);
    int c = g_getaddrinfo("127.0.0.1", "-1", NULL, &minusOne);
    BOOL ok = a == 0 && IsIpv4Node(eighty, AI_NUMERICHOST_, 0, 0, Ipv4(127, 0, 0, 1), 80) &&
              b == 0 && IsIpv4Node(spaced, AI_NUMERICHOST_, 0, 0, Ipv4(127, 0, 0, 1), 80) &&
              c == 0 && IsIpv4Node(minusOne, AI_NUMERICHOST_, 0, 0, Ipv4(127, 0, 0, 1), 65535);
    Verdict(ok, "service-numbers");
    EmitNamed("eighty", (DWORD)a); EmitNamed("leading-space", (DWORD)b); EmitNamed("minus-one", (DWORD)c);
    if (minusOne != NULL) EmitNamed("minus-one-port", htons(((const TEST_SOCKADDR_IN *)minusOne->ai_addr)->sin_port));
    Emit("\r\n");
    g_freeaddrinfo(eighty); g_freeaddrinfo(spaced); g_freeaddrinfo(minusOne);
}

static void CheckNoNode(void)
{
    TEST_ADDRINFO hints, *loopback = NULL, *passive = NULL, *ipv6 = NULL;
    int a, b, c;
    BOOL ok, ipv6Ok;
    a = g_getaddrinfo(NULL, "80", NULL, &loopback);
    Hints(&hints, AI_PASSIVE_, AF_INET_, SOCK_STREAM_, 0);
    b = g_getaddrinfo(NULL, "80", &hints, &passive);
    Hints(&hints, 0, AF_INET6_, 0, 0);
    c = g_getaddrinfo(NULL, "80", &hints, &ipv6);
    ok = a == 0 && CountNodes(loopback) == 1 && IsIpv4Node(loopback, 0, 0, 0, Ipv4(127, 0, 0, 1), 80) &&
         b == 0 && CountNodes(passive) == 1 && IsIpv4Node(passive, 0, SOCK_STREAM_, 0, 0, 80);
    ipv6Ok = c == 0 && CountNodes(ipv6) == 1 && ipv6->ai_family == AF_INET6_ &&
             ipv6->ai_addrlen == sizeof(TEST_SOCKADDR_IN6) &&
             ((const TEST_SOCKADDR_IN6 *)ipv6->ai_addr)->sin6_addr[15] == 1 &&
             ((const TEST_SOCKADDR_IN6 *)ipv6->ai_addr)->sin6_port == htons(80);
    Verdict(ok && ipv6Ok, "no-node");
    EmitNamed("loopback", (DWORD)a); EmitNamed("passive", (DWORD)b); EmitNamed("inet6", (DWORD)c);
    EmitNamed("unspec-nodes", CountNodes(loopback)); Emit("\r\n");
    if (ipv6 != NULL) EmitNode("no-node-inet6", ipv6);
    g_freeaddrinfo(loopback); g_freeaddrinfo(passive); g_freeaddrinfo(ipv6);
}

static void CheckCanonNameNumeric(void)
{
    TEST_ADDRINFO hints, *result = NULL;
    int status;
    Hints(&hints, AI_CANONNAME_, AF_UNSPEC_, 0, 0);
    status = g_getaddrinfo("127.0.0.1", NULL, &hints, &result);
    Verdict(status == 0 && result != NULL && AnsiEqual((const char *)result->ai_canonname, "127.0.0.1") &&
            (result->ai_flags & AI_NUMERICHOST_), "canonname-numeric");
    EmitNamed("status", (DWORD)status);
    Emit(" canonname="); EmitQuoted(result != NULL ? (const char *)result->ai_canonname : NULL); Emit("\r\n");
    g_freeaddrinfo(result);
}

static void CheckInet6Numeric(void)
{
    TEST_ADDRINFO hints, *result = NULL;
    int status;
    Hints(&hints, AI_NUMERICHOST_, AF_INET6_, 0, 0);
    status = g_getaddrinfo("127.0.0.1", NULL, &hints, &result);
    Verdict(status == WSAHOST_NOT_FOUND_ && result == NULL, "inet6-numeric");
    EmitNamed("status", (DWORD)status); Emit("\r\n");
    g_freeaddrinfo(result);
}

static void CheckIpv6LiteralName(void)
{
    TEST_ADDRINFO hints, *result = NULL;
    int status;
    const TEST_SOCKADDR_IN6 *sa;
    BOOL ok;
    Hints(&hints, AI_NUMERICHOST_, AF_UNSPEC_, 0, 0);
    status = g_getaddrinfo("fe80--1s4.ipv6-literal.net", "80", &hints, &result);
    sa = result != NULL ? (const TEST_SOCKADDR_IN6 *)result->ai_addr : NULL;
    ok = status == 0 && CountNodes(result) == 1 && result->ai_family == AF_INET6_ &&
         (result->ai_flags & AI_NUMERICHOST_) && sa->sin6_addr[0] == 0xFE && sa->sin6_addr[1] == 0x80 &&
         sa->sin6_addr[15] == 1 && sa->sin6_scope_id == 4 && sa->sin6_port == htons(80);
    Verdict(ok, "ipv6-literal-name");
    EmitNamed("status", (DWORD)status); Emit("\r\n");
    if (result != NULL) EmitNode("ipv6-literal-name", result);
    g_freeaddrinfo(result);
}

static void CheckLookups(void)
{
    TEST_ADDRINFO hints, *localhost = NULL, *named = NULL, *own = NULL, *unknown = NULL, *node;
    char hostName[256];
    int a, b, c = -1, d;
    BOOL ok;
    DWORD started;

    started = GetTickCount();
    a = g_getaddrinfo("localhost", NULL, NULL, &localhost);
    ok = a == 0 && localhost != NULL;
    for (node = localhost; node != NULL; node = node->ai_next)
        if (node->ai_family == AF_INET_ && !IsIpv4Node(node, 0, 0, 0, Ipv4(127, 0, 0, 1), 0)) ok = FALSE;
    Verdict(ok, "lookup-localhost");
    EmitNamed("status", (DWORD)a); EmitNamed("nodes", CountNodes(localhost));
    EmitNamed("ms", GetTickCount() - started); Emit("\r\n");
    for (node = localhost; node != NULL; node = node->ai_next) EmitNode("localhost", node);

    Hints(&hints, AI_CANONNAME_, AF_INET_, 0, 0);
    b = g_getaddrinfo("localhost", "80", &hints, &named);
    Emit("ADDRINFO: INFO lookup-canonname"); EmitNamed("status", (DWORD)b); Emit("\r\n");
    for (node = named; node != NULL; node = node->ai_next) EmitNode("localhost:80", node);

    if (gethostname(hostName, sizeof(hostName)) == 0) {
        started = GetTickCount();
        c = g_getaddrinfo(hostName, NULL, NULL, &own);
        Emit("ADDRINFO: INFO lookup-own-name"); EmitNamed("status", (DWORD)c); EmitNamed("nodes", CountNodes(own));
        EmitNamed("ms", GetTickCount() - started); Emit("\r\n");
        for (node = own; node != NULL; node = node->ai_next) EmitNode("own-name", node);
    }
    started = GetTickCount();
    d = g_getaddrinfo("no-such-host.invalid", NULL, NULL, &unknown);
    Emit("ADDRINFO: INFO lookup-unknown"); EmitNamed("status", (DWORD)d); EmitNamed("nodes", CountNodes(unknown));
    EmitNamed("ms", GetTickCount() - started); Emit("\r\n");
    g_freeaddrinfo(localhost); g_freeaddrinfo(named); g_freeaddrinfo(own); g_freeaddrinfo(unknown);
}

static void CheckNameInfo(void)
{
    TEST_SOCKADDR_IN address;
    char host[64], service[32], tiny[4];
    TEST_SERVENT *http;
    int numeric, named, small, ansiSmall, noAddress, badFamily, shortLength;
    BOOL ok;

    Zero(&address, sizeof(address));
    address.sin_family = AF_INET_;
    address.sin_port = htons(80);
    address.sin_addr = Ipv4(127, 0, 0, 1);

    host[0] = service[0] = 0;
    numeric = g_getnameinfo(&address, sizeof(address), host, sizeof(host), service, sizeof(service),
                            NI_NUMERICHOST_ | NI_NUMERICSERV_);
    Verdict(numeric == 0 && AnsiEqual(host, "127.0.0.1") && AnsiEqual(service, "80"), "nameinfo-numeric");
    EmitNamed("status", (DWORD)numeric); Emit(" host="); EmitQuoted(host); Emit(" service="); EmitQuoted(service);
    Emit("\r\n");

    /* the service's name from the services database, as Windows XP asks it */
    http = getservbyport(htons(80), "tcp");
    service[0] = 0;
    named = g_getnameinfo(&address, sizeof(address), NULL, 0, service, sizeof(service), 0);
    Verdict(http != NULL ? (named == 0 && AnsiEqual(service, http->s_name)) : named != 0, "nameinfo-service");
    EmitNamed("status", (DWORD)named); Emit(" service="); EmitQuoted(service);
    Emit(" database="); EmitQuoted(http != NULL ? http->s_name : NULL); Emit("\r\n");

    /* a host buffer too small for the numeric text: the wide function fails
       in WSAAddressToStringW (WSAEFAULT); the ANSI form converts from its
       own buffer and fails in the conversion (ERROR_INSUFFICIENT_BUFFER) */
    {
        WCHAR wideTiny[4];
        small = g_GetNameInfoW(&address, sizeof(address), wideTiny, 4, NULL, 0, NI_NUMERICHOST_);
    }
    ansiSmall = g_getnameinfo(&address, sizeof(address), tiny, sizeof(tiny), NULL, 0, NI_NUMERICHOST_);
    noAddress = g_getnameinfo(NULL, sizeof(address), host, sizeof(host), NULL, 0, NI_NUMERICHOST_);
    address.sin_family = 5;
    badFamily = g_getnameinfo(&address, sizeof(address), host, sizeof(host), NULL, 0, NI_NUMERICHOST_);
    address.sin_family = AF_INET_;
    shortLength = g_getnameinfo(&address, 15, host, sizeof(host), NULL, 0, NI_NUMERICHOST_);
    ok = small == WSAEFAULT_ && ansiSmall == ERROR_INSUFFICIENT_BUFFER && noAddress == WSAEFAULT_ &&
         badFamily == WSAEAFNOSUPPORT_ && shortLength == WSAEFAULT_;
    Verdict(ok, "nameinfo-errors");
    EmitNamed("wide-small-host", (DWORD)small); EmitNamed("ansi-small-host", (DWORD)ansiSmall);
    EmitNamed("no-address", (DWORD)noAddress); EmitNamed("family-5", (DWORD)badFamily);
    EmitNamed("length-15", (DWORD)shortLength); Emit("\r\n");

    /* reverse lookups through the name space provider (recorded) */
    host[0] = 0;
    named = g_getnameinfo(&address, sizeof(address), host, sizeof(host), NULL, 0, 0);
    Emit("ADDRINFO: INFO nameinfo-lookup"); EmitNamed("status", (DWORD)named); Emit(" host="); EmitQuoted(host);
    Emit("\r\n");
    host[0] = 0;
    named = g_getnameinfo(&address, sizeof(address), host, sizeof(host), NULL, 0, NI_NOFQDN_);
    Emit("ADDRINFO: INFO nameinfo-nofqdn"); EmitNamed("status", (DWORD)named); Emit(" host="); EmitQuoted(host);
    Emit("\r\n");
    address.sin_addr = Ipv4(192, 0, 2, 1);
    host[0] = 0;
    named = g_getnameinfo(&address, sizeof(address), host, sizeof(host), NULL, 0, NI_NAMEREQD_);
    Emit("ADDRINFO: INFO nameinfo-namereqd"); EmitNamed("status", (DWORD)named); Emit(" host="); EmitQuoted(host);
    Emit("\r\n");
    /* No name for the address and no NI_NAMEREQD: Windows XP writes the
       numeric text but returns the reverse lookup's error all the same, so
       GetNameInfoW fails with the text in the buffer and getnameinfo fails
       without converting it. (An address with a name gives 0 and the name.) */
    {
        WCHAR wideHost[64];
        int wideStatus;
        wideHost[0] = 0;
        wideStatus = g_GetNameInfoW(&address, sizeof(address), wideHost, 64, NULL, 0, 0);
        host[0] = 0;
        named = g_getnameinfo(&address, sizeof(address), host, sizeof(host), NULL, 0, 0);
        Verdict(wideStatus == 0 ? (named == 0 && host[0] != 0)
                                : (named == wideStatus && host[0] == 0 && WideEqualAnsi(wideHost, "192.0.2.1")),
                "nameinfo-fallback");
        EmitNamed("wide-status", (DWORD)wideStatus); Emit(" wide-host="); EmitQuotedWide(wideHost);
        EmitNamed("status", (DWORD)named); Emit(" host="); EmitQuoted(host); Emit("\r\n");

        /* The same address with a service buffer as well: Windows XP's
           service step stores its own result over the lookup's error, so the
           call succeeds and returns the numeric text and the port. */
        host[0] = service[0] = 0;
        named = g_getnameinfo(&address, sizeof(address), host, sizeof(host), service, sizeof(service),
                              NI_NUMERICSERV_);
        Verdict(named == 0 && AnsiEqual(service, "80") &&
                (wideStatus != 0 ? AnsiEqual(host, "192.0.2.1") : host[0] != 0),
                "nameinfo-fallback-service");
        EmitNamed("status", (DWORD)named); Emit(" host="); EmitQuoted(host); Emit(" service=");
        EmitQuoted(service); Emit("\r\n");
    }
}

static void CheckWide(void)
{
    static const WCHAR node[] = { '1','2','7','.','0','.','0','.','1', 0 };
    static const WCHAR service[] = { '8','0', 0 };
    TEST_ADDRINFO hints, *result = NULL;
    TEST_SOCKADDR_IN address;
    WCHAR host[32], serviceText[16];
    int status, nameStatus;
    BOOL ok;
    Hints(&hints, AI_CANONNAME_, AF_INET_, SOCK_DGRAM_, 0);
    status = g_GetAddrInfoW(node, service, &hints, &result);
    ok = status == 0 && CountNodes(result) == 1 &&
         IsIpv4Node(result, AI_NUMERICHOST_, SOCK_DGRAM_, 0, Ipv4(127, 0, 0, 1), 80) &&
         WideEqualAnsi((const WCHAR *)result->ai_canonname, "127.0.0.1");
    Zero(&address, sizeof(address));
    address.sin_family = AF_INET_;
    address.sin_port = htons(80);
    address.sin_addr = Ipv4(127, 0, 0, 1);
    host[0] = serviceText[0] = 0;
    nameStatus = g_GetNameInfoW(&address, sizeof(address), host, 32, serviceText, 16,
                                NI_NUMERICHOST_ | NI_NUMERICSERV_);
    ok = ok && nameStatus == 0 && WideEqualAnsi(host, "127.0.0.1") && WideEqualAnsi(serviceText, "80");
    Verdict(ok, "wide");
    EmitNamed("GetAddrInfoW", (DWORD)status); EmitNamed("GetNameInfoW", (DWORD)nameStatus);
    Emit(" canonname="); EmitQuotedWide(result != NULL ? (const WCHAR *)result->ai_canonname : NULL);
    Emit(" host="); EmitQuotedWide(host); Emit("\r\n");
    g_FreeAddrInfoW(result);
    g_freeaddrinfo(NULL);                       /* nothing to free: no crash */
}

static BOOL ResolveFunctions(void)
{
    static const WCHAR ws2Name[] = { 'w','s','2','_','3','2','.','d','l','l', 0 };
    HMODULE ws2 = LoadLibraryW(ws2Name);
    if (ws2 == NULL) return FALSE;
    g_getaddrinfo = (PFN_getaddrinfo)GetProcAddress(ws2, "getaddrinfo");
    g_GetAddrInfoW = (PFN_GetAddrInfoW)GetProcAddress(ws2, "GetAddrInfoW");
    g_freeaddrinfo = (PFN_freeaddrinfo)GetProcAddress(ws2, "freeaddrinfo");
    g_FreeAddrInfoW = (PFN_freeaddrinfo)GetProcAddress(ws2, "FreeAddrInfoW");
    g_getnameinfo = (PFN_getnameinfo)GetProcAddress(ws2, "getnameinfo");
    g_GetNameInfoW = (PFN_GetNameInfoW)GetProcAddress(ws2, "GetNameInfoW");
#ifdef ADDRINFO_TEST_MODULE
    /* Lab build (-DADDRINFO_TEST_MODULE=L"name.dll"): the functions from that
       module -- a new ExWsock under another name, next to the program -- to
       try a change before it is installed. */
    {
        HMODULE module = LoadLibraryW(ADDRINFO_TEST_MODULE);
        if (module == NULL) return FALSE;
        g_getaddrinfo = (PFN_getaddrinfo)GetProcAddress(module, "getaddrinfo");
        g_GetAddrInfoW = (PFN_GetAddrInfoW)GetProcAddress(module, "GetAddrInfoW");
        g_freeaddrinfo = (PFN_freeaddrinfo)GetProcAddress(module, "freeaddrinfo");
        g_FreeAddrInfoW = (PFN_freeaddrinfo)GetProcAddress(module, "FreeAddrInfoW");
        g_getnameinfo = (PFN_getnameinfo)GetProcAddress(module, "getnameinfo");
        g_GetNameInfoW = (PFN_GetNameInfoW)GetProcAddress(module, "GetNameInfoW");
    }
#endif
    return g_getaddrinfo != NULL && g_GetAddrInfoW != NULL && g_freeaddrinfo != NULL && g_FreeAddrInfoW != NULL &&
           g_getnameinfo != NULL && g_GetNameInfoW != NULL;
}

static int RunChecks(void)
{
    TEST_WSADATA data;
    if (!ResolveFunctions()) {
        Verdict(FALSE, "functions"); Emit(" missing\r\n");
        Emit("ADDRINFO: RESULT pass=0 fail=1\r\n");
        return 1;
    }
    CheckNotStarted();
    if (WSAStartup(0x0202, &data) != 0) {
        Verdict(FALSE, "wsastartup"); Emit("\r\n");
    } else {
        CheckErrors();
        CheckNumeric();
        CheckNumericForms();
        CheckNumericShort();
        CheckService("service-both", "domain", 0);
        CheckService("service-tcp-name", "http", 0);
        CheckService("service-udp-name", "tftp", 0);
        CheckService("service-unknown", "no-such-service", 0);
        CheckService("service-datagram-hint", "http", SOCK_DGRAM_);
        CheckServiceNumbers();
        CheckNoNode();
        CheckCanonNameNumeric();
        CheckInet6Numeric();
        CheckIpv6LiteralName();
        CheckLookups();
        CheckNameInfo();
        CheckWide();
        WSACleanup();
    }
    Emit("ADDRINFO: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed); Emit("\r\n");
    return g_failed;
}

void __stdcall start(void)
{
    ExitProcess((UINT)RunChecks());
}
