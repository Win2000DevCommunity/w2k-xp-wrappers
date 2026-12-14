/*===========================================================================
  tcptabletest.c -- on-target test of Windows XP's TCP/UDP owner tables in
                    iphlpapi: GetExtendedTcpTable, GetExtendedUdpTable,
                    AllocateAndGetTcp/UdpExTableFromStack,
                    GetOwnerModuleFromTcp/UdpEntry and the statistics
                    functions that take an address family (Windows 2000 +
                    ExWrapper: ExWsock; Windows XP SP3: iphlpapi's own).

  The program sets up, over the loopback interface:
    - in this process: a listening TCP socket, a client connected to it and
      the server's end of that connection, a UDP socket, and a connection
      the client closed first (TIME_WAIT);
    - in a child process (this program run with "--child <port>"): a client
      connected to our listener -- what Steam does to find out which
      process is at the other end of a local connection --, a listening
      socket and a UDP socket.
  Then it asks the tables, one "TCPTABLE: PASS|FAIL <check> ..." line per
  check on the console and COM1, and "TCPTABLE: RESULT pass=<n> fail=<m>"
  at the end (the exit code is the number of failures):

    tcp-size-<class>    no buffer: ERROR_INSUFFICIENT_BUFFER and Windows XP's
                        size estimate -- the stack's connection count times
                        the row size plus room for ten more rows (BASIC 0xD4,
                        OWNER_PID 0xFC, OWNER_MODULE 0x650 bytes);
    tcp-table-<class>   a big enough buffer: every class lists what it
                        should (listeners only, connections only, or both),
                        the OWNER classes name this process, the child and
                        the System process (listeners nobody in user mode
                        owns: NetBT's and the SMB server's);
    tcp-order           bOrder sorts as Windows XP's CompareTcpRow does;
    tcp-errors          bad family, class or size pointer: ERROR_INVALID_PARAMETER;
                        AF_INET6 without an IPv6 stack: ERROR_NOT_SUPPORTED;
    udp-size-/udp-table-<class>  the same for UDP;
    owner-module-*      GetOwnerModuleFromTcp/UdpEntry: the program's name and
                        full path, Windows XP's size answer and refusals;
    allocate-*          AllocateAndGetTcp/UdpExTableFromStack;
    stats-*             Get{Tcp,Udp,Ip,Icmp}StatisticsEx.
  Lines starting "TCPTABLE: INFO" record values without judging them.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) LPVOID  WINAPI HeapAlloc(HANDLE, DWORD, SIZE_T);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE, DWORD, LPVOID);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE, UINT);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);

typedef struct {
    DWORD cb; LPWSTR lpReserved, lpDesktop, lpTitle;
    DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    WORD wShowWindow, cbReserved2; BYTE *lpReserved2; HANDLE hStdInput, hStdOutput, hStdError;
} TEST_STARTUPINFOW;
typedef struct { HANDLE hProcess, hThread; DWORD dwProcessId, dwThreadId; } TEST_PROCESS_INFORMATION;
__declspec(dllimport) BOOL WINAPI CreateProcessW(LPCWSTR, LPWSTR, PVOID, PVOID, BOOL, DWORD, PVOID, LPCWSTR,
                                                 TEST_STARTUPINFOW *, TEST_PROCESS_INFORMATION *);

/*---------------------------------------------------------------------------
  Winsock.
---------------------------------------------------------------------------*/
typedef ULONG_PTR SOCKET;
#define INVALID_SOCKET_ ((SOCKET)~(ULONG_PTR)0)

typedef struct {
    WORD  wVersion, wHighVersion;
    char  szDescription[257];
    char  szSystemStatus[129];
    unsigned short iMaxSockets, iMaxUdpDg;
    char *lpVendorInfo;
} TEST_WSADATA;

typedef struct {
    SHORT  sin_family;
    USHORT sin_port;              /* network order */
    ULONG  sin_addr;              /* network order */
    char   sin_zero[8];
} TEST_SOCKADDR_IN;

__declspec(dllimport) int    WINAPI WSAStartup(WORD, TEST_WSADATA *);
__declspec(dllimport) int    WINAPI WSACleanup(void);
__declspec(dllimport) SOCKET WINAPI socket(int, int, int);
__declspec(dllimport) int    WINAPI bind(SOCKET, const void *, int);
__declspec(dllimport) int    WINAPI listen(SOCKET, int);
__declspec(dllimport) SOCKET WINAPI accept(SOCKET, void *, int *);
__declspec(dllimport) int    WINAPI connect(SOCKET, const void *, int);
__declspec(dllimport) int    WINAPI closesocket(SOCKET);
__declspec(dllimport) int    WINAPI getsockname(SOCKET, void *, int *);
__declspec(dllimport) int    WINAPI getpeername(SOCKET, void *, int *);
__declspec(dllimport) int    WINAPI recv(SOCKET, char *, int, int);
__declspec(dllimport) int    WINAPI send(SOCKET, const char *, int, int);

#define AF_INET_          2
#define AF_INET6_         23
#define SOCK_STREAM_      1
#define SOCK_DGRAM_       2
#define IPPROTO_TCP_      6
#define IPPROTO_UDP_      17
#define LOOPBACK_ADDRESS  0x0100007FUL     /* 127.0.0.1, network order */

/*---------------------------------------------------------------------------
  iphlpapi, looked up by name so the program starts on any system and says
  which function is missing.
---------------------------------------------------------------------------*/
typedef DWORD (WINAPI *PFN_GetExtendedTable)(PVOID, DWORD *, BOOL, ULONG, int, ULONG);
typedef DWORD (WINAPI *PFN_GetStatistics)(PVOID);
typedef DWORD (WINAPI *PFN_GetStatisticsEx)(PVOID, DWORD);
typedef DWORD (WINAPI *PFN_AllocateAndGetExTable)(PVOID *, BOOL, HANDLE, DWORD, DWORD);
typedef DWORD (WINAPI *PFN_GetOwnerModule)(PVOID, int, PVOID, DWORD *);

static PFN_GetExtendedTable     g_GetExtendedTcpTable, g_GetExtendedUdpTable;
static PFN_GetStatistics        g_GetTcpStatistics, g_GetUdpStatistics, g_GetIpStatistics, g_GetIcmpStatistics;
static PFN_GetStatisticsEx      g_GetTcpStatisticsEx, g_GetUdpStatisticsEx, g_GetIpStatisticsEx,
                                g_GetIcmpStatisticsEx;
static PFN_AllocateAndGetExTable g_AllocateAndGetTcpExTableFromStack, g_AllocateAndGetUdpExTableFromStack;
static PFN_GetOwnerModule       g_GetOwnerModuleFromTcpEntry, g_GetOwnerModuleFromUdpEntry;

/* Table classes (TCP_TABLE_CLASS / UDP_TABLE_CLASS) and their row sizes. */
#define TCP_TABLE_BASIC_LISTENER          0
#define TCP_TABLE_BASIC_CONNECTIONS       1
#define TCP_TABLE_BASIC_ALL               2
#define TCP_TABLE_OWNER_PID_LISTENER      3
#define TCP_TABLE_OWNER_PID_CONNECTIONS   4
#define TCP_TABLE_OWNER_PID_ALL           5
#define TCP_TABLE_OWNER_MODULE_LISTENER   6
#define TCP_TABLE_OWNER_MODULE_CONNECTIONS 7
#define TCP_TABLE_OWNER_MODULE_ALL        8
#define UDP_TABLE_BASIC                   0
#define UDP_TABLE_OWNER_PID               1
#define UDP_TABLE_OWNER_MODULE            2

#define MIB_TCP_STATE_LISTEN              2
#define MIB_TCP_STATE_ESTAB               5
#define MIB_TCP_STATE_TIME_WAIT           11

#define ERROR_INSUFFICIENT_BUFFER_        122
#define ERROR_INVALID_PARAMETER_          87
#define ERROR_NOT_SUPPORTED_              50

/* One TCP row as every class has it: the MIB_TCPROW fields, then (OWNER
   classes) the owning process, then (MODULE classes) the creation time and
   the module information. */
typedef struct {
    DWORD state, localAddress, localPort, remoteAddress, remotePort;
    DWORD owningPid;                 /* 0 for the BASIC classes */
    BOOL  moduleInfoNonZero;         /* MODULE classes only */
    BOOL  timestampNonZero;
    const BYTE *raw;                 /* the row itself */
} TEST_TCP_ROW;

typedef struct {
    DWORD localAddress, localPort, owningPid;
    const BYTE *raw;
} TEST_UDP_ROW;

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

static void EmitWide(const WCHAR *text)
{
    char narrow[2];
    narrow[1] = 0;
    for (; text != NULL && *text != 0; text++) {
        narrow[0] = (*text < 0x80) ? (char)*text : '?';
        Emit(narrow);
    }
}

/* "TCPTABLE: PASS|FAIL <check>" -- the caller adds detail and ends the line. */
static void Verdict(BOOL passed, const char *check)
{
    Emit(passed ? "TCPTABLE: PASS " : "TCPTABLE: FAIL ");
    Emit(check);
    if (passed) g_passed++; else g_failed++;
}

static void Zero(void *memory, DWORD bytes)
{
    BYTE *at = (BYTE *)memory;
    while (bytes-- != 0) *at++ = 0;
}

static DWORD DwordAt(const BYTE *at)
{
    return (DWORD)at[0] | ((DWORD)at[1] << 8) | ((DWORD)at[2] << 16) | ((DWORD)at[3] << 24);
}

static USHORT HostPort(DWORD networkPortField)
{
    return (USHORT)(((networkPortField & 0xFF) << 8) | ((networkPortField >> 8) & 0xFF));
}

/*---------------------------------------------------------------------------
  Sockets.
---------------------------------------------------------------------------*/
static void LoopbackAddress(TEST_SOCKADDR_IN *address, USHORT networkPort)
{
    Zero(address, sizeof(*address));
    address->sin_family = AF_INET_;
    address->sin_port = networkPort;
    address->sin_addr = LOOPBACK_ADDRESS;
}

static SOCKET BoundSocket(int type, int protocol)
{
    TEST_SOCKADDR_IN address;
    SOCKET s = socket(AF_INET_, type, protocol);
    if (s == INVALID_SOCKET_) return s;
    LoopbackAddress(&address, 0);
    if (bind(s, &address, sizeof(address)) != 0) {
        closesocket(s);
        return INVALID_SOCKET_;
    }
    return s;
}

static USHORT NetworkPortOf(SOCKET s)
{
    TEST_SOCKADDR_IN address;
    int length = sizeof(address);
    Zero(&address, sizeof(address));
    getsockname(s, &address, &length);
    return address.sin_port;
}

static SOCKET ConnectTo(USHORT networkPort)
{
    TEST_SOCKADDR_IN address;
    SOCKET s = BoundSocket(SOCK_STREAM_, IPPROTO_TCP_);
    if (s == INVALID_SOCKET_) return s;
    LoopbackAddress(&address, networkPort);
    if (connect(s, &address, sizeof(address)) != 0) {
        closesocket(s);
        return INVALID_SOCKET_;
    }
    return s;
}

/*---------------------------------------------------------------------------
  The child: "--child <listener port>". It connects to the parent's
  listener, opens its own listener and UDP socket, sends their ports (4
  bytes, network order) and waits until the parent closes the connection.
---------------------------------------------------------------------------*/
static DWORD ParseChildPort(void)
{
    static const WCHAR marker[] = { '-','-','c','h','i','l','d',' ', 0 };
    const WCHAR *line = GetCommandLineW();
    DWORD port = 0;
    for (; *line != 0; line++) {
        int i = 0;
        while (marker[i] != 0 && line[i] == marker[i]) i++;
        if (marker[i] == 0) {
            line += i;
            while (*line >= '0' && *line <= '9') port = port * 10 + (DWORD)(*line++ - '0');
            return port;
        }
    }
    return 0;
}

static int RunChild(DWORD hostPort)
{
    TEST_WSADATA data;
    SOCKET client, listener, datagram;
    USHORT ports[2];
    char byte;
    if (WSAStartup(0x0202, &data) != 0) return 1;
    client = ConnectTo((USHORT)(((hostPort & 0xFF) << 8) | ((hostPort >> 8) & 0xFF)));
    listener = BoundSocket(SOCK_STREAM_, IPPROTO_TCP_);
    datagram = BoundSocket(SOCK_DGRAM_, IPPROTO_UDP_);
    if (client == INVALID_SOCKET_ || listener == INVALID_SOCKET_ || datagram == INVALID_SOCKET_) return 2;
    listen(listener, 1);
    ports[0] = NetworkPortOf(listener);
    ports[1] = NetworkPortOf(datagram);
    send(client, (const char *)ports, sizeof(ports), 0);
    recv(client, &byte, 1, 0);            /* returns when the parent closes */
    closesocket(datagram);
    closesocket(listener);
    closesocket(client);
    WSACleanup();
    return 0;
}

/*---------------------------------------------------------------------------
  The System process's id, from the process list (Toolhelp).
---------------------------------------------------------------------------*/
typedef struct {
    DWORD dwSize, cntUsage, th32ProcessID;
    ULONG_PTR th32DefaultHeapID;
    DWORD th32ModuleID, cntThreads, th32ParentProcessID;
    LONG  pcPriClassBase;
    DWORD dwFlags;
    WCHAR szExeFile[260];
} TEST_PROCESSENTRY32W;
typedef HANDLE (WINAPI *PFN_CreateToolhelp32Snapshot)(DWORD, DWORD);
typedef BOOL   (WINAPI *PFN_Process32W)(HANDLE, TEST_PROCESSENTRY32W *);

static DWORD SystemProcessId(void)
{
    static const WCHAR kernel32Name[] = { 'k','e','r','n','e','l','3','2','.','d','l','l', 0 };
    HMODULE kernel32 = LoadLibraryW(kernel32Name);
    PFN_CreateToolhelp32Snapshot createSnapshot =
        (PFN_CreateToolhelp32Snapshot)GetProcAddress(kernel32, "CreateToolhelp32Snapshot");
    PFN_Process32W first = (PFN_Process32W)GetProcAddress(kernel32, "Process32FirstW");
    PFN_Process32W next = (PFN_Process32W)GetProcAddress(kernel32, "Process32NextW");
    TEST_PROCESSENTRY32W entry;
    HANDLE snapshot;
    DWORD systemId = 0xFFFFFFFF;
    BOOL more;
    if (createSnapshot == NULL || first == NULL || next == NULL) return systemId;
    snapshot = createSnapshot(2 /* TH32CS_SNAPPROCESS */, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return systemId;
    entry.dwSize = sizeof(entry);
    for (more = first(snapshot, &entry); more; more = next(snapshot, &entry)) {
        const WCHAR *name = entry.szExeFile;
        if (name[0] == 'S' && name[1] == 'y' && name[2] == 's' && name[3] == 't' && name[4] == 'e' &&
            name[5] == 'm' && name[6] == 0) {
            systemId = entry.th32ProcessID;
            break;
        }
    }
    CloseHandle(snapshot);
    return systemId;
}

/*---------------------------------------------------------------------------
  Reading the tables.
---------------------------------------------------------------------------*/
static DWORD TcpRowSize(int tableClass)
{
    if (tableClass <= TCP_TABLE_BASIC_ALL) return 0x14;
    if (tableClass <= TCP_TABLE_OWNER_PID_ALL) return 0x18;
    return 0xA0;
}

/* The rows of a TCP table of `tableClass` read into `rows` (at most `capacity`). */
static DWORD ParseTcpTable(const BYTE *table, int tableClass, TEST_TCP_ROW *rows, DWORD capacity)
{
    DWORD count = DwordAt(table), rowSize = TcpRowSize(tableClass), i, j;
    const BYTE *row = table + (tableClass >= TCP_TABLE_OWNER_MODULE_LISTENER ? 8 : 4);
    if (count > capacity) count = capacity;
    for (i = 0; i < count; i++, row += rowSize) {
        rows[i].state = DwordAt(row);
        rows[i].localAddress = DwordAt(row + 4);
        rows[i].localPort = DwordAt(row + 8);
        rows[i].remoteAddress = DwordAt(row + 12);
        rows[i].remotePort = DwordAt(row + 16);
        rows[i].owningPid = tableClass >= TCP_TABLE_OWNER_PID_LISTENER ? DwordAt(row + 20) : 0;
        rows[i].timestampNonZero = FALSE;
        rows[i].moduleInfoNonZero = FALSE;
        rows[i].raw = row;
        if (tableClass >= TCP_TABLE_OWNER_MODULE_LISTENER) {
            rows[i].timestampNonZero = DwordAt(row + 24) != 0 || DwordAt(row + 28) != 0;
            for (j = 0; j < 128; j++)
                if (row[32 + j] != 0) rows[i].moduleInfoNonZero = TRUE;
        }
    }
    return count;
}

static DWORD UdpRowSize(int tableClass)
{
    return tableClass == UDP_TABLE_BASIC ? 8 : tableClass == UDP_TABLE_OWNER_PID ? 12 : 0xA0;
}

static DWORD ParseUdpTable(const BYTE *table, int tableClass, TEST_UDP_ROW *rows, DWORD capacity)
{
    DWORD count = DwordAt(table), rowSize = UdpRowSize(tableClass), i;
    const BYTE *row = table + (tableClass == UDP_TABLE_OWNER_MODULE ? 8 : 4);
    if (count > capacity) count = capacity;
    for (i = 0; i < count; i++, row += rowSize) {
        rows[i].localAddress = DwordAt(row);
        rows[i].localPort = DwordAt(row + 4);
        rows[i].owningPid = tableClass != UDP_TABLE_BASIC ? DwordAt(row + 8) : 0;
        rows[i].raw = row;
    }
    return count;
}

/* The row with this local and remote end (remotePort 0: any listener row). */
static const TEST_TCP_ROW *FindTcpRow(const TEST_TCP_ROW *rows, DWORD count, USHORT localPort,
                                      USHORT remotePort, DWORD state)
{
    DWORD i;
    for (i = 0; i < count; i++)
        if (rows[i].state == state && (USHORT)rows[i].localPort == localPort &&
            (remotePort == 0 || (USHORT)rows[i].remotePort == remotePort) &&
            rows[i].localAddress == LOOPBACK_ADDRESS)
            return &rows[i];
    return NULL;
}

static const TEST_UDP_ROW *FindUdpRow(const TEST_UDP_ROW *rows, DWORD count, USHORT localPort)
{
    DWORD i;
    for (i = 0; i < count; i++)
        if ((USHORT)rows[i].localPort == localPort && rows[i].localAddress == LOOPBACK_ADDRESS)
            return &rows[i];
    return NULL;
}

/* Windows XP's CompareTcpRow: local address (network byte order, byte by
   byte), local port, remote address, remote port. */
static int CompareTcpRows(const TEST_TCP_ROW *a, const TEST_TCP_ROW *b)
{
    int shift;
    for (shift = 0; shift < 32; shift += 8)
        if (((a->localAddress >> shift) & 0xFF) != ((b->localAddress >> shift) & 0xFF))
            return (int)((a->localAddress >> shift) & 0xFF) - (int)((b->localAddress >> shift) & 0xFF);
    if (HostPort(a->localPort) != HostPort(b->localPort))
        return (int)HostPort(a->localPort) - (int)HostPort(b->localPort);
    for (shift = 0; shift < 32; shift += 8)
        if (((a->remoteAddress >> shift) & 0xFF) != ((b->remoteAddress >> shift) & 0xFF))
            return (int)((a->remoteAddress >> shift) & 0xFF) - (int)((b->remoteAddress >> shift) & 0xFF);
    return (int)HostPort(a->remotePort) - (int)HostPort(b->remotePort);
}

/*---------------------------------------------------------------------------
  The scene the checks look at.
---------------------------------------------------------------------------*/
static DWORD  g_selfPid, g_childPid, g_systemPid;
static USHORT g_listenerPort, g_clientPort, g_timeWaitPort, g_udpPort;
static USHORT g_childClientPort, g_childListenerPort, g_childUdpPort;
static HANDLE g_heap;

#define TABLE_BYTES   (256 * 1024)
#define ROW_CAPACITY  2048
static TEST_TCP_ROW g_tcpRows[ROW_CAPACITY];
static TEST_UDP_ROW g_udpRows[ROW_CAPACITY];

/* tcp-size-<class>: Windows XP's size estimate for a call without a buffer. */
static void CheckTcpSize(int tableClass)
{
    static const DWORD slack[3] = { 0xD4, 0xFC, 0x650 };
    static const char *names[9] = { "tcp-size-basic-listener", "tcp-size-basic-connections", "tcp-size-basic-all",
                                    "tcp-size-pid-listener", "tcp-size-pid-connections", "tcp-size-pid-all",
                                    "tcp-size-module-listener", "tcp-size-module-connections",
                                    "tcp-size-module-all" };
    DWORD size = 0, rowSize = TcpRowSize(tableClass), extra = slack[tableClass / 3];
    DWORD rc = g_GetExtendedTcpTable(NULL, &size, FALSE, AF_INET_, tableClass, 0);
    BOOL shape = size > extra && (size - extra) % rowSize == 0;
    Verdict(rc == ERROR_INSUFFICIENT_BUFFER_ && shape, names[tableClass]);
    EmitNamed("rc", rc); EmitNamed("size", size); EmitNamed("rows", shape ? (size - extra) / rowSize : 0);
    Emit("\r\n");
}

/* tcp-table-<class>: what each class lists, and whose it says it is. */
static void CheckTcpTable(int tableClass)
{
    static const char *names[9] = { "tcp-table-basic-listener", "tcp-table-basic-connections", "tcp-table-basic-all",
                                    "tcp-table-pid-listener", "tcp-table-pid-connections", "tcp-table-pid-all",
                                    "tcp-table-module-listener", "tcp-table-module-connections",
                                    "tcp-table-module-all" };
    BYTE *table = (BYTE *)HeapAlloc(g_heap, 0, TABLE_BYTES);
    DWORD size = TABLE_BYTES, rc, count, i, listeners = 0, connections = 0;
    BOOL wantListeners = tableClass % 3 != 1, wantConnections = tableClass % 3 != 0;
    BOOL owner = tableClass >= TCP_TABLE_OWNER_PID_LISTENER, ok, systemRow = FALSE, systemOk = TRUE;
    const TEST_TCP_ROW *listener, *client, *server, *childClient, *childServer, *childListener, *timeWait;
    if (table == NULL) return;
    rc = g_GetExtendedTcpTable(table, &size, FALSE, AF_INET_, tableClass, 0);
    count = rc == 0 ? ParseTcpTable(table, tableClass, g_tcpRows, ROW_CAPACITY) : 0;
    for (i = 0; i < count; i++) {
        if (g_tcpRows[i].state == MIB_TCP_STATE_LISTEN) listeners++; else connections++;
        if (g_tcpRows[i].state == MIB_TCP_STATE_LISTEN &&
            (HostPort(g_tcpRows[i].localPort) == 139 || HostPort(g_tcpRows[i].localPort) == 445)) {
            systemRow = TRUE;
            if (owner && g_tcpRows[i].owningPid != g_systemPid) systemOk = FALSE;
        }
    }
    listener = FindTcpRow(g_tcpRows, count, g_listenerPort, 0, MIB_TCP_STATE_LISTEN);
    client = FindTcpRow(g_tcpRows, count, g_clientPort, g_listenerPort, MIB_TCP_STATE_ESTAB);
    server = FindTcpRow(g_tcpRows, count, g_listenerPort, g_clientPort, MIB_TCP_STATE_ESTAB);
    childClient = FindTcpRow(g_tcpRows, count, g_childClientPort, g_listenerPort, MIB_TCP_STATE_ESTAB);
    childServer = FindTcpRow(g_tcpRows, count, g_listenerPort, g_childClientPort, MIB_TCP_STATE_ESTAB);
    childListener = FindTcpRow(g_tcpRows, count, g_childListenerPort, 0, MIB_TCP_STATE_LISTEN);
    timeWait = FindTcpRow(g_tcpRows, count, g_timeWaitPort, g_listenerPort, MIB_TCP_STATE_TIME_WAIT);

    ok = rc == 0 && (wantListeners || listeners == 0) && (wantConnections || connections == 0) &&
         (!wantListeners || (listener != NULL && childListener != NULL)) &&
         (!wantConnections || (client != NULL && server != NULL && childClient != NULL && childServer != NULL));
    if (ok && owner) {
        if (wantListeners)
            ok = listener->owningPid == g_selfPid && childListener->owningPid == g_childPid && systemOk;
        if (ok && wantConnections)
            ok = client->owningPid == g_selfPid && server->owningPid == g_selfPid &&
                 childClient->owningPid == g_childPid && childServer->owningPid == g_selfPid;
    }
    Verdict(ok, names[tableClass]);
    EmitNamed("rc", rc); EmitNamed("rows", count); EmitNamed("listeners", listeners);
    EmitNamed("connections", connections);
    if (owner) {
        if (listener != NULL) EmitNamed("listener-pid-self", listener->owningPid == g_selfPid);
        if (childClient != NULL) EmitNamed("child-client-pid-child", childClient->owningPid == g_childPid);
        if (childListener != NULL) EmitNamed("child-listener-pid-child", childListener->owningPid == g_childPid);
        if (systemRow) EmitNamed("smb-listener-pid-system", systemOk);
    }
    Emit("\r\n");
    if (owner && timeWait != NULL) {
        Emit("TCPTABLE: INFO time-wait-owner class="); EmitDecimal((DWORD)tableClass);
        EmitNamed("pid-zero", timeWait->owningPid == 0); EmitNamed("pid-self", timeWait->owningPid == g_selfPid);
        Emit("\r\n");
    }
    if (tableClass >= TCP_TABLE_OWNER_MODULE_LISTENER && rc == 0 && (listener != NULL || client != NULL)) {
        const TEST_TCP_ROW *own = listener != NULL ? listener : client;
        Emit("TCPTABLE: INFO module-row class="); EmitDecimal((DWORD)tableClass);
        EmitNamed("timestamp-set", own->timestampNonZero); EmitNamed("module-info-set", own->moduleInfoNonZero);
        Emit("\r\n");
    }
    HeapFree(g_heap, 0, table);
}

/* tcp-order: bOrder sorts the rows. */
static void CheckTcpOrder(void)
{
    BYTE *table = (BYTE *)HeapAlloc(g_heap, 0, TABLE_BYTES);
    DWORD size = TABLE_BYTES, rc, count, i;
    BOOL sorted = TRUE;
    if (table == NULL) return;
    rc = g_GetExtendedTcpTable(table, &size, TRUE, AF_INET_, TCP_TABLE_OWNER_PID_ALL, 0);
    count = rc == 0 ? ParseTcpTable(table, TCP_TABLE_OWNER_PID_ALL, g_tcpRows, ROW_CAPACITY) : 0;
    for (i = 1; i < count; i++)
        if (CompareTcpRows(&g_tcpRows[i - 1], &g_tcpRows[i]) > 0) sorted = FALSE;
    Verdict(rc == 0 && count > 1 && sorted, "tcp-order");
    EmitNamed("rc", rc); EmitNamed("rows", count); Emit("\r\n");
    HeapFree(g_heap, 0, table);
}

/* tcp-errors: Windows XP's refusals. */
static void CheckTcpErrors(void)
{
    BYTE table[64];
    DWORD size = sizeof(table);
    DWORD badFamily = g_GetExtendedTcpTable(table, &size, FALSE, 3, TCP_TABLE_BASIC_ALL, 0);
    DWORD inet6, badClass, negativeClass, nullSize, udpInet6, udpBadClass;
    size = sizeof(table);
    inet6 = g_GetExtendedTcpTable(table, &size, FALSE, AF_INET6_, TCP_TABLE_OWNER_PID_ALL, 0);
    size = 0;
    badClass = g_GetExtendedTcpTable(NULL, &size, FALSE, AF_INET_, 9, 0);
    size = 0;
    negativeClass = g_GetExtendedTcpTable(NULL, &size, FALSE, AF_INET_, -1, 0);
    nullSize = g_GetExtendedTcpTable(table, NULL, FALSE, AF_INET_, TCP_TABLE_BASIC_ALL, 0);
    size = sizeof(table);
    udpInet6 = g_GetExtendedUdpTable(table, &size, FALSE, AF_INET6_, UDP_TABLE_OWNER_PID, 0);
    size = 0;
    udpBadClass = g_GetExtendedUdpTable(NULL, &size, FALSE, AF_INET_, 3, 0);
    Verdict(badFamily == ERROR_INVALID_PARAMETER_ && inet6 == ERROR_NOT_SUPPORTED_ &&
            badClass == ERROR_INVALID_PARAMETER_ && negativeClass == ERROR_INVALID_PARAMETER_ &&
            nullSize == ERROR_INVALID_PARAMETER_ && udpInet6 == ERROR_NOT_SUPPORTED_ &&
            udpBadClass == ERROR_INVALID_PARAMETER_, "tcp-errors");
    EmitNamed("family-3", badFamily); EmitNamed("inet6", inet6); EmitNamed("class-9", badClass);
    EmitNamed("class-minus-1", negativeClass); EmitNamed("null-size", nullSize);
    EmitNamed("udp-inet6", udpInet6); EmitNamed("udp-class-3", udpBadClass);
    Emit("\r\n");
}

/* udp-size-<class> and udp-table-<class>. */
static void CheckUdp(int tableClass)
{
    static const char *sizeNames[3] = { "udp-size-basic", "udp-size-pid", "udp-size-module" };
    static const char *tableNames[3] = { "udp-table-basic", "udp-table-pid", "udp-table-module" };
    static const DWORD slack[3] = { 0x5C, 0x84, 0x650 };
    BYTE *table = (BYTE *)HeapAlloc(g_heap, 0, TABLE_BYTES);
    DWORD size = 0, rowSize = UdpRowSize(tableClass), rc, count, i;
    const TEST_UDP_ROW *own, *child;
    BOOL shape, ok, systemRow = FALSE, systemOk = TRUE;
    if (table == NULL) return;

    rc = g_GetExtendedUdpTable(NULL, &size, FALSE, AF_INET_, tableClass, 0);
    shape = size > slack[tableClass] && (size - slack[tableClass]) % rowSize == 0;
    Verdict(rc == ERROR_INSUFFICIENT_BUFFER_ && shape, sizeNames[tableClass]);
    EmitNamed("rc", rc); EmitNamed("size", size); Emit("\r\n");

    size = TABLE_BYTES;
    rc = g_GetExtendedUdpTable(table, &size, FALSE, AF_INET_, tableClass, 0);
    count = rc == 0 ? ParseUdpTable(table, tableClass, g_udpRows, ROW_CAPACITY) : 0;
    own = FindUdpRow(g_udpRows, count, g_udpPort);
    child = FindUdpRow(g_udpRows, count, g_childUdpPort);
    for (i = 0; i < count; i++)
        if (HostPort(g_udpRows[i].localPort) == 137 || HostPort(g_udpRows[i].localPort) == 138) {
            systemRow = TRUE;
            if (tableClass != UDP_TABLE_BASIC && g_udpRows[i].owningPid != g_systemPid) systemOk = FALSE;
        }
    ok = rc == 0 && own != NULL && child != NULL;
    if (ok && tableClass != UDP_TABLE_BASIC)
        ok = own->owningPid == g_selfPid && child->owningPid == g_childPid && systemOk;
    Verdict(ok, tableNames[tableClass]);
    EmitNamed("rc", rc); EmitNamed("rows", count);
    if (systemRow && tableClass != UDP_TABLE_BASIC) EmitNamed("netbt-pid-system", systemOk);
    Emit("\r\n");
    HeapFree(g_heap, 0, table);
}

/* owner-module-*: GetOwnerModuleFromTcpEntry / GetOwnerModuleFromUdpEntry
   on the child's rows: the program's file name and full path. */
static BOOL NameIsProgram(const WCHAR *name)
{
    static const char program[] = "tcptabt.exe";
    int i;
    for (i = 0; program[i] != 0; i++) {
        WCHAR c = name[i];
        if (c >= 'A' && c <= 'Z') c = (WCHAR)(c + 32);
        if (c != (WCHAR)program[i]) return FALSE;
    }
    return name[i] == 0;
}

static BOOL PathEndsWithProgram(const WCHAR *path)
{
    const WCHAR *last = path;
    for (; *path != 0; path++)
        if (*path == '\\') last = path + 1;
    return NameIsProgram(last);
}

static void CheckOwnerModule(BOOL tcp)
{
    BYTE *table = (BYTE *)HeapAlloc(g_heap, 0, TABLE_BYTES);
    BYTE *info = (BYTE *)HeapAlloc(g_heap, 0, 4096);
    DWORD size = TABLE_BYTES, rc, count, infoSize = 0, sizeRc, badClass, nullRow, nullSize;
    const BYTE *row = NULL;
    const WCHAR *name, *path;
    BOOL ok;
    if (table == NULL || info == NULL) return;
    if (tcp) {
        const TEST_TCP_ROW *found;
        rc = g_GetExtendedTcpTable(table, &size, FALSE, AF_INET_, TCP_TABLE_OWNER_MODULE_ALL, 0);
        count = rc == 0 ? ParseTcpTable(table, TCP_TABLE_OWNER_MODULE_ALL, g_tcpRows, ROW_CAPACITY) : 0;
        found = FindTcpRow(g_tcpRows, count, g_childClientPort, g_listenerPort, MIB_TCP_STATE_ESTAB);
        if (found != NULL) row = found->raw;
    } else {
        const TEST_UDP_ROW *found;
        rc = g_GetExtendedUdpTable(table, &size, FALSE, AF_INET_, UDP_TABLE_OWNER_MODULE, 0);
        count = rc == 0 ? ParseUdpTable(table, UDP_TABLE_OWNER_MODULE, g_udpRows, ROW_CAPACITY) : 0;
        found = FindUdpRow(g_udpRows, count, g_childUdpPort);
        if (found != NULL) row = found->raw;
    }
    if (row == NULL) {
        Verdict(FALSE, tcp ? "owner-module-tcp" : "owner-module-udp");
        Emit(" (the child's row is missing)\r\n");
        return;
    }
    {
        PFN_GetOwnerModule getOwnerModule = tcp ? g_GetOwnerModuleFromTcpEntry : g_GetOwnerModuleFromUdpEntry;
        sizeRc = getOwnerModule((PVOID)row, 0, info, &infoSize);
        size = 4096;
        badClass = getOwnerModule((PVOID)row, 1, info, &size);
        size = 4096;
        nullRow = getOwnerModule(NULL, 0, info, &size);
        nullSize = getOwnerModule((PVOID)row, 0, info, NULL);
        size = 4096;
        rc = getOwnerModule((PVOID)row, 0, info, &size);
    }
    name = *(const WCHAR **)info;
    path = *(const WCHAR **)(info + sizeof(PVOID));
    ok = sizeRc == ERROR_INSUFFICIENT_BUFFER_ && infoSize > 8 && rc == 0 && name != NULL && path != NULL &&
         NameIsProgram(name) && PathEndsWithProgram(path) && badClass == ERROR_INVALID_PARAMETER_ &&
         nullRow == ERROR_INVALID_PARAMETER_ && nullSize == ERROR_INVALID_PARAMETER_;
    Verdict(ok, tcp ? "owner-module-tcp" : "owner-module-udp");
    EmitNamed("size-rc", sizeRc); EmitNamed("size", infoSize); EmitNamed("rc", rc);
    EmitNamed("class-1", badClass); EmitNamed("null-row", nullRow); EmitNamed("null-size", nullSize);
    if (rc == 0) { Emit(" name="); EmitWide(name); }
    Emit("\r\n");
    HeapFree(g_heap, 0, info);
    HeapFree(g_heap, 0, table);
}

/* allocate-tcp-ex / allocate-udp-ex: the Windows XP RTM functions. */
static void CheckAllocate(BOOL tcp)
{
    PVOID table = NULL;
    DWORD rc, count;
    BOOL ok;
    if (tcp) {
        const TEST_TCP_ROW *listener, *childClient;
        rc = g_AllocateAndGetTcpExTableFromStack(&table, TRUE, g_heap, 0, AF_INET_);
        count = rc == 0 ? ParseTcpTable((const BYTE *)table, TCP_TABLE_OWNER_PID_ALL, g_tcpRows, ROW_CAPACITY) : 0;
        listener = FindTcpRow(g_tcpRows, count, g_listenerPort, 0, MIB_TCP_STATE_LISTEN);
        childClient = FindTcpRow(g_tcpRows, count, g_childClientPort, g_listenerPort, MIB_TCP_STATE_ESTAB);
        ok = rc == 0 && listener != NULL && listener->owningPid == g_selfPid && childClient != NULL &&
             childClient->owningPid == g_childPid;
        Verdict(ok, "allocate-tcp-ex");
    } else {
        const TEST_UDP_ROW *own;
        rc = g_AllocateAndGetUdpExTableFromStack(&table, TRUE, g_heap, 0, AF_INET_);
        count = rc == 0 ? ParseUdpTable((const BYTE *)table, UDP_TABLE_OWNER_PID, g_udpRows, ROW_CAPACITY) : 0;
        own = FindUdpRow(g_udpRows, count, g_udpPort);
        ok = rc == 0 && own != NULL && own->owningPid == g_selfPid;
        Verdict(ok, "allocate-udp-ex");
    }
    EmitNamed("rc", rc); EmitNamed("rows", count); Emit("\r\n");
    if (table != NULL) HeapFree(g_heap, 0, table);
}

/* stats-*: the statistics functions that take a family. */
static void CheckStatistics(const char *check, PFN_GetStatistics plain, PFN_GetStatisticsEx extended,
                            DWORD bytes)
{
    /* room for the largest of them: MIB_ICMP_EX, 0x810 bytes */
    static BYTE first[0x1000], second[0x1000], scratch[0x1000];
    DWORD plainRc, extendedRc, inet6Rc, badFamilyRc, nullRc;
    Zero(first, sizeof(first));
    Zero(second, sizeof(second));
    plainRc = plain(first);
    extendedRc = extended(second, AF_INET_);
    inet6Rc = extended(scratch, AF_INET6_);
    badFamilyRc = extended(scratch, 3);
    nullRc = extended(NULL, AF_INET_);
    /* the first dword of each MIB_*STATS is a configuration value, stable
       between the two calls (RtoAlgorithm, dwForwarding, dwInDatagrams may
       move: only the configuration fields are compared) */
    Verdict(plainRc == 0 && extendedRc == 0 && inet6Rc == ERROR_NOT_SUPPORTED_ &&
            badFamilyRc == ERROR_INVALID_PARAMETER_ && nullRc == ERROR_INVALID_PARAMETER_ &&
            (bytes == 0 || DwordAt(first) == DwordAt(second)), check);
    EmitNamed("rc", extendedRc); EmitNamed("inet6", inet6Rc); EmitNamed("family-3", badFamilyRc);
    EmitNamed("null", nullRc); Emit("\r\n");
}

/*---------------------------------------------------------------------------
  Setup and run.
---------------------------------------------------------------------------*/
static BOOL ResolveFunctions(void)
{
    static const WCHAR iphlpapiName[] = { 'i','p','h','l','p','a','p','i','.','d','l','l', 0 };
    HMODULE iphlpapi = LoadLibraryW(iphlpapiName);
    if (iphlpapi == NULL) return FALSE;
#define RESOLVE(variable, type, name) \
    variable = (type)GetProcAddress(iphlpapi, name); \
    if (variable == NULL) { Emit("TCPTABLE: FAIL resolve "); Emit(name); Emit("\r\n"); g_failed++; }
    RESOLVE(g_GetExtendedTcpTable, PFN_GetExtendedTable, "GetExtendedTcpTable");
    RESOLVE(g_GetExtendedUdpTable, PFN_GetExtendedTable, "GetExtendedUdpTable");
    RESOLVE(g_GetTcpStatistics, PFN_GetStatistics, "GetTcpStatistics");
    RESOLVE(g_GetUdpStatistics, PFN_GetStatistics, "GetUdpStatistics");
    RESOLVE(g_GetIpStatistics, PFN_GetStatistics, "GetIpStatistics");
    RESOLVE(g_GetIcmpStatistics, PFN_GetStatistics, "GetIcmpStatistics");
    RESOLVE(g_GetTcpStatisticsEx, PFN_GetStatisticsEx, "GetTcpStatisticsEx");
    RESOLVE(g_GetUdpStatisticsEx, PFN_GetStatisticsEx, "GetUdpStatisticsEx");
    RESOLVE(g_GetIpStatisticsEx, PFN_GetStatisticsEx, "GetIpStatisticsEx");
    RESOLVE(g_GetIcmpStatisticsEx, PFN_GetStatisticsEx, "GetIcmpStatisticsEx");
    RESOLVE(g_AllocateAndGetTcpExTableFromStack, PFN_AllocateAndGetExTable, "AllocateAndGetTcpExTableFromStack");
    RESOLVE(g_AllocateAndGetUdpExTableFromStack, PFN_AllocateAndGetExTable, "AllocateAndGetUdpExTableFromStack");
    RESOLVE(g_GetOwnerModuleFromTcpEntry, PFN_GetOwnerModule, "GetOwnerModuleFromTcpEntry");
    RESOLVE(g_GetOwnerModuleFromUdpEntry, PFN_GetOwnerModule, "GetOwnerModuleFromUdpEntry");
#undef RESOLVE
    return g_failed == 0;
}

/* The child process, started with "--child <listener port>". */
static BOOL StartChild(TEST_PROCESS_INFORMATION *child)
{
    static WCHAR commandLine[600];
    WCHAR path[520];
    TEST_STARTUPINFOW startup;
    DWORD length = GetModuleFileNameW(NULL, path, 520), i, at = 0, port = HostPort(g_listenerPort);
    char digits[8];
    int digitCount = 0;
    commandLine[at++] = '"';
    for (i = 0; i < length; i++) commandLine[at++] = path[i];
    commandLine[at++] = '"';
    {
        static const char suffix[] = " --child ";
        for (i = 0; suffix[i] != 0; i++) commandLine[at++] = (WCHAR)suffix[i];
    }
    do { digits[digitCount++] = (char)('0' + port % 10); port /= 10; } while (port != 0);
    while (digitCount > 0) commandLine[at++] = (WCHAR)digits[--digitCount];
    commandLine[at] = 0;
    Zero(&startup, sizeof(startup));
    startup.cb = sizeof(startup);
    return CreateProcessW(path, commandLine, NULL, NULL, FALSE, 0, NULL, NULL, &startup, child);
}

static int RunChecks(void)
{
    TEST_WSADATA data;
    TEST_PROCESS_INFORMATION child;
    SOCKET listener, client, server, datagram, childServer, closingClient, closingServer;
    USHORT childPorts[2];
    int tableClass, received = 0;

    g_heap = GetProcessHeap();
    g_selfPid = GetCurrentProcessId();
    g_systemPid = SystemProcessId();
    if (!ResolveFunctions() || WSAStartup(0x0202, &data) != 0) {
        Emit("TCPTABLE: RESULT pass=0 fail="); EmitDecimal((DWORD)(g_failed + 1)); Emit(" (setup)\r\n");
        return g_failed + 1;
    }

    /* this process: listener, a connection, a UDP socket, a TIME_WAIT */
    listener = BoundSocket(SOCK_STREAM_, IPPROTO_TCP_);
    listen(listener, 8);
    g_listenerPort = NetworkPortOf(listener);
    client = ConnectTo(g_listenerPort);
    server = accept(listener, NULL, NULL);
    g_clientPort = NetworkPortOf(client);
    datagram = BoundSocket(SOCK_DGRAM_, IPPROTO_UDP_);
    g_udpPort = NetworkPortOf(datagram);
    closingClient = ConnectTo(g_listenerPort);
    closingServer = accept(listener, NULL, NULL);
    g_timeWaitPort = NetworkPortOf(closingClient);
    closesocket(closingClient);              /* the client closes first: it goes to TIME_WAIT */
    Sleep(200);
    closesocket(closingServer);
    Sleep(200);

    /* the child: its client connection, listener and UDP socket */
    if (!StartChild(&child)) {
        Emit("TCPTABLE: RESULT pass=0 fail=1 (child process)\r\n");
        return 1;
    }
    g_childPid = child.dwProcessId;
    childServer = accept(listener, NULL, NULL);
    {
        TEST_SOCKADDR_IN peer;
        int length = sizeof(peer);
        Zero(&peer, sizeof(peer));
        getpeername(childServer, &peer, &length);
        g_childClientPort = peer.sin_port;
    }
    while (received < (int)sizeof(childPorts)) {
        int got = recv(childServer, (char *)childPorts + received, (int)sizeof(childPorts) - received, 0);
        if (got <= 0) break;
        received += got;
    }
    g_childListenerPort = childPorts[0];
    g_childUdpPort = childPorts[1];

    Emit("TCPTABLE: INFO scene");
    EmitNamed("listener", HostPort(g_listenerPort)); EmitNamed("client", HostPort(g_clientPort));
    EmitNamed("time-wait", HostPort(g_timeWaitPort)); EmitNamed("udp", HostPort(g_udpPort));
    EmitNamed("child-client", HostPort(g_childClientPort)); EmitNamed("child-listener", HostPort(g_childListenerPort));
    EmitNamed("child-udp", HostPort(g_childUdpPort)); EmitNamed("system-pid-known", g_systemPid != 0xFFFFFFFF);
    Emit("\r\n");

    for (tableClass = TCP_TABLE_BASIC_LISTENER; tableClass <= TCP_TABLE_OWNER_MODULE_ALL; tableClass++)
        CheckTcpSize(tableClass);
    for (tableClass = TCP_TABLE_BASIC_LISTENER; tableClass <= TCP_TABLE_OWNER_MODULE_ALL; tableClass++)
        CheckTcpTable(tableClass);
    CheckTcpOrder();
    CheckTcpErrors();
    for (tableClass = UDP_TABLE_BASIC; tableClass <= UDP_TABLE_OWNER_MODULE; tableClass++)
        CheckUdp(tableClass);
    CheckOwnerModule(TRUE);
    CheckOwnerModule(FALSE);
    CheckAllocate(TRUE);
    CheckAllocate(FALSE);
    CheckStatistics("stats-tcp", g_GetTcpStatistics, g_GetTcpStatisticsEx, 4);
    CheckStatistics("stats-udp", g_GetUdpStatistics, g_GetUdpStatisticsEx, 0);
    CheckStatistics("stats-ip", g_GetIpStatistics, g_GetIpStatisticsEx, 4);
    CheckStatistics("stats-icmp", g_GetIcmpStatistics, g_GetIcmpStatisticsEx, 0);

    /* let the child go */
    closesocket(childServer);
    if (WaitForSingleObject(child.hProcess, 10000) != 0) TerminateProcess(child.hProcess, 1);
    CloseHandle(child.hProcess);
    CloseHandle(child.hThread);
    closesocket(datagram);
    closesocket(server);
    closesocket(client);
    closesocket(listener);
    WSACleanup();
    Emit("TCPTABLE: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed); Emit("\r\n");
    return g_failed;
}

void __stdcall start(void)
{
    DWORD childPort = ParseChildPort();
    if (childPort != 0) ExitProcess((UINT)RunChild(childPort));
    ExitProcess((UINT)RunChecks());
}
