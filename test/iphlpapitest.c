/*===========================================================================
  iphlpapitest.c -- on-target test of Windows XP's GetBestInterfaceEx and
                    ICMP echo functions through the installed iphlpapi.dll
                    (Windows 2000 + ExWrapper: ExWsock).

  Windows XP added iphlpapi!GetBestInterfaceEx, the SOCKADDR form of
  GetBestInterface. Outlook's MAPI layer (OLMAPI32.DLL) delay-imports it; the
  augmented iphlpapi.dll forwards the name to ExWsock, which answers as
  Windows XP SP3's iphlpapi does (modules/exwsock/exwsock_bestinterface.c).

  This program checks, on the installed system (and gives the same verdicts
  on Windows XP, where the function is native):
    * export: iphlpapi.dll exports GetBestInterfaceEx by name; the line names
      the module that implements it (ExWsock on Windows 2000, iphlpapi on
      Windows XP);
    * ipv4: for 127.0.0.1 and for 192.0.2.1 (TEST-NET-1, which may or may not
      have a route), GetBestInterfaceEx gives exactly GetBestInterface's
      answer -- the result and the interface index;
    * ipv4-no-index: AF_INET with no index pointer: GetBestInterface's own
      answer (ERROR_INVALID_PARAMETER);
    * ipv4-mapped: ::ffff:127.0.0.1 answers as 127.0.0.1;
    * ipv6: ::1 needs the IPv6 stack. Where there is none (Windows 2000;
      Windows XP SP3 until IPv6 is installed: an AF_INET6 socket cannot be
      made) the answer is ERROR_NOT_SUPPORTED and the index is left alone;
      with an IPv6 stack it is NO_ERROR. With no index pointer the answer is
      ERROR_INVALID_PARAMETER either way;
    * bad-arguments: a NULL address, AF_UNSPEC and AF_IPX are
      ERROR_INVALID_PARAMETER;
    * icmp-*: the ICMP echo functions Windows XP moved into iphlpapi
      (modules/exwsock/exwsock_icmp.c on Windows 2000): every one exported by
      name; a ping of 127.0.0.1 through IcmpSendEcho (with and without IP
      options) and IcmpSendEcho2 -- synchronous, with an event and with an
      APC routine (ERROR_IO_PENDING, then IcmpParseReplies) -- answered by
      127.0.0.1 with the data sent; a reply buffer one byte too small
      (ERROR_INSUFFICIENT_BUFFER); IcmpParseReplies on a buffer that holds no
      reply (its status becomes the last error; IP_NEGOTIATING_IPSEC reads
      IP_DEST_HOST_UNREACHABLE); Icmp6CreateFile without an IPv6 stack
      (ERROR_FILE_NOT_FOUND, as Windows XP before "netsh interface ipv6
      install"); IcmpCloseHandle; and the older register_icmp / do_echo_req /
      do_echo_rep round trip.

  Results go to the console and to COM1, one "IPHLP: PASS|FAIL <check>" line
  each, then "IPHLP: RESULT pass=<n> fail=<m>". The exit code is the number
  of failures.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) SIZE_T  WINAPI VirtualQuery(LPCVOID, MEMORY_BASIC_INFORMATION *, SIZE_T);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD   WINAPI SleepEx(DWORD, BOOL);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);

#define GENERIC_WRITE                  0x40000000UL
#define OPEN_EXISTING                  3UL
#define ERROR_NOT_SUPPORTED_           50UL
#define NO_ERROR_                      0UL
#define AF_UNSPEC_                     0
#define AF_INET_                       2
#define AF_IPX_                        6
#define AF_INET6_                      23
#define SOCK_STREAM_                   1
#define INVALID_SOCKET_                ((ULONG_PTR)~0UL)
#define UNTOUCHED_INDEX                0xDEADBEEFUL

typedef DWORD (WINAPI *PFN_GetBestInterface)(ULONG, PDWORD);
typedef DWORD (WINAPI *PFN_GetBestInterfaceEx)(PVOID, PDWORD);
typedef struct { BYTE Ttl, Tos, Flags, OptionsSize; BYTE *OptionsData; } TEST_IP_OPTIONS;
typedef struct {
    ULONG Address, Status, RoundTripTime;
    USHORT DataSize, Reserved;
    BYTE *Data;
    TEST_IP_OPTIONS Options;
} TEST_ECHO_REPLY;
typedef HANDLE (WINAPI *PFN_IcmpCreateFile)(void);
typedef BOOL   (WINAPI *PFN_IcmpCloseHandle)(HANDLE);
typedef DWORD  (WINAPI *PFN_IcmpSendEcho)(HANDLE, ULONG, PVOID, WORD, TEST_IP_OPTIONS *, PVOID, DWORD, DWORD);
typedef DWORD  (WINAPI *PFN_IcmpSendEcho2)(HANDLE, HANDLE, PVOID, PVOID, ULONG, PVOID, WORD, TEST_IP_OPTIONS *,
                                          PVOID, DWORD, DWORD);
typedef DWORD  (WINAPI *PFN_IcmpParseReplies)(PVOID, DWORD);
typedef HANDLE (WINAPI *PFN_register_icmp)(void);
typedef DWORD  (WINAPI *PFN_do_echo_req)(HANDLE, ULONG, PVOID, int, BYTE *, int, int, int, int, int);
typedef DWORD  (WINAPI *PFN_do_echo_rep)(HANDLE, PVOID, int, int *, int *, int *, int *, int *, BYTE *, int *);
typedef int (WINAPI *PFN_WSAStartup)(WORD, PVOID);
typedef ULONG_PTR (WINAPI *PFN_socket)(int, int, int);
typedef int (WINAPI *PFN_closesocket)(ULONG_PTR);

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime). The serial port is
  opened per line and closed again, never held (see aesprovtest.c).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   200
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
        port = CreateFileW(serialPort, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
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

static void EmitWide(const WCHAR *text)
{
    char unit[2] = { 0, 0 };
    for (; *text != 0; text++) {
        unit[0] = (*text >= 0x20 && *text < 0x7F) ? (char)*text : '?';
        Emit(unit);
    }
}

/* "IPHLP: PASS|FAIL <check>" -- the caller adds any detail and ends the line. */
static void Verdict(BOOL passed, const char *check)
{
    Emit(passed ? "IPHLP: PASS " : "IPHLP: FAIL ");
    Emit(check);
    if (passed) g_passed++; else g_failed++;
}

static void EmitResult(const char *label, DWORD result, DWORD index)
{
    Emit(" "); Emit(label); Emit("="); EmitDecimal(result);
    Emit("/"); EmitDecimal(index);
}

/*---------------------------------------------------------------------------
  Addresses.
---------------------------------------------------------------------------*/
typedef struct { BYTE Bytes[28]; } SOCKET_ADDRESS_BUFFER;   /* room for a SOCKADDR_IN6 */

static void Clear(SOCKET_ADDRESS_BUFFER *address)
{
    int index;
    for (index = 0; index < 28; index++) address->Bytes[index] = 0;
}

/* A SOCKADDR_IN; the address in network order. */
static void Ipv4(SOCKET_ADDRESS_BUFFER *address, BYTE a, BYTE b, BYTE c, BYTE d)
{
    Clear(address);
    address->Bytes[0] = AF_INET_;
    address->Bytes[4] = a; address->Bytes[5] = b; address->Bytes[6] = c; address->Bytes[7] = d;
}

/* A SOCKADDR_IN6 for ::ffff:a.b.c.d (mapped) or ::1 (loopback). */
static void Ipv6(SOCKET_ADDRESS_BUFFER *address, BOOL mapped, BYTE a, BYTE b, BYTE c, BYTE d)
{
    Clear(address);
    address->Bytes[0] = AF_INET6_;
    if (mapped) {
        address->Bytes[8 + 10] = 0xFF; address->Bytes[8 + 11] = 0xFF;
        address->Bytes[8 + 12] = a; address->Bytes[8 + 13] = b;
        address->Bytes[8 + 14] = c; address->Bytes[8 + 15] = d;
    } else {
        address->Bytes[8 + 15] = 1;
    }
}

static ULONG Ipv4Value(BYTE a, BYTE b, BYTE c, BYTE d)
{
    return (ULONG)a | ((ULONG)b << 8) | ((ULONG)c << 16) | ((ULONG)d << 24);
}

/* Whether the system has an IPv6 stack: an AF_INET6 socket can be made. */
static BOOL HasIpv6Stack(void)
{
    static const WCHAR ws2Name[] = { 'w','s','2','_','3','2','.','d','l','l', 0 };
    HMODULE ws2 = LoadLibraryW(ws2Name);
    PFN_WSAStartup startup;
    PFN_socket makeSocket;
    PFN_closesocket closeSocket;
    BYTE data[512];
    ULONG_PTR handle;
    if (ws2 == NULL) return FALSE;
    startup = (PFN_WSAStartup)GetProcAddress(ws2, "WSAStartup");
    makeSocket = (PFN_socket)GetProcAddress(ws2, "socket");
    closeSocket = (PFN_closesocket)GetProcAddress(ws2, "closesocket");
    if (startup == NULL || makeSocket == NULL || closeSocket == NULL || startup(0x0202, data) != 0) return FALSE;
    handle = makeSocket(AF_INET6_, SOCK_STREAM_, 0);
    if (handle == INVALID_SOCKET_) return FALSE;
    closeSocket(handle);
    return TRUE;
}

/*---------------------------------------------------------------------------
  icmp-*: the ICMP echo functions.
---------------------------------------------------------------------------*/
#define ERROR_FILE_NOT_FOUND_          2UL
#define ERROR_INSUFFICIENT_BUFFER_     122UL
#define ERROR_IO_PENDING_              997UL
#define IP_DEST_HOST_UNREACHABLE_      11003UL
#define IP_REQ_TIMED_OUT_              11010UL
#define IP_NEGOTIATING_IPSEC_          11032UL
#define IP_FLAG_DF_                    0x02
#define WAIT_OBJECT_0_                 0UL
#define WAIT_IO_COMPLETION_            0xC0UL
#define ECHO_TIMEOUT_MS                3000UL
#define REPLY_BUFFER_BYTES             512UL
#define LAST_ERROR_MARK                0x5EEDUL

static const char kEchoData[] = "ExWrapper ICMP echo";      /* 19 bytes, sent without the terminator */
#define ECHO_DATA_BYTES  19
static BYTE  g_replyBuffer[REPLY_BUFFER_BYTES];
static int   g_apcCalls;
static PVOID g_apcContextSeen;

static void WINAPI EchoApc(PVOID context, PVOID ioStatusBlock, ULONG reserved)
{
    (void)ioStatusBlock; (void)reserved;
    g_apcCalls++;
    g_apcContextSeen = context;
}

/* One reply from 127.0.0.1, successful, with our data, the data pointer
   inside the reply buffer. */
static BOOL LoopbackReplyGood(DWORD replies)
{
    const TEST_ECHO_REPLY *reply = (const TEST_ECHO_REPLY *)g_replyBuffer;
    int i;
    if (replies != 1 || reply->Address != Ipv4Value(127, 0, 0, 1) || reply->Status != 0 ||
        reply->DataSize != ECHO_DATA_BYTES)
        return FALSE;
    if (reply->Data < g_replyBuffer || reply->Data + ECHO_DATA_BYTES > g_replyBuffer + REPLY_BUFFER_BYTES)
        return FALSE;
    for (i = 0; i < ECHO_DATA_BYTES; i++)
        if (reply->Data[i] != (BYTE)kEchoData[i]) return FALSE;
    return TRUE;
}

static void ClearReplyBuffer(void)
{
    DWORD i;
    for (i = 0; i < REPLY_BUFFER_BYTES; i++) g_replyBuffer[i] = 0xCD;
}

static void EmitReply(DWORD replies, DWORD error)
{
    const TEST_ECHO_REPLY *reply = (const TEST_ECHO_REPLY *)g_replyBuffer;
    Emit(" replies="); EmitDecimal(replies);
    Emit(" error="); EmitDecimal(error);
    if (replies != 0) {
        Emit(" status="); EmitDecimal(reply->Status);
        Emit(" size="); EmitDecimal(reply->DataSize);
    }
}

static void CheckIcmp(HMODULE iphlpapi, BOOL ipv6)
{
    static const char *const names[] = {
        "IcmpCreateFile", "IcmpCloseHandle", "IcmpSendEcho", "IcmpSendEcho2", "IcmpParseReplies",
        "Icmp6CreateFile", "Icmp6SendEcho2", "Icmp6ParseReplies", "register_icmp", "do_echo_req", "do_echo_rep" };
    PFN_IcmpCreateFile   icmpCreateFile   = (PFN_IcmpCreateFile)GetProcAddress(iphlpapi, "IcmpCreateFile");
    PFN_IcmpCloseHandle  icmpCloseHandle  = (PFN_IcmpCloseHandle)GetProcAddress(iphlpapi, "IcmpCloseHandle");
    PFN_IcmpSendEcho     icmpSendEcho     = (PFN_IcmpSendEcho)GetProcAddress(iphlpapi, "IcmpSendEcho");
    PFN_IcmpSendEcho2    icmpSendEcho2    = (PFN_IcmpSendEcho2)GetProcAddress(iphlpapi, "IcmpSendEcho2");
    PFN_IcmpParseReplies icmpParseReplies = (PFN_IcmpParseReplies)GetProcAddress(iphlpapi, "IcmpParseReplies");
    PFN_IcmpCreateFile   icmp6CreateFile  = (PFN_IcmpCreateFile)GetProcAddress(iphlpapi, "Icmp6CreateFile");
    PFN_register_icmp    registerIcmp     = (PFN_register_icmp)GetProcAddress(iphlpapi, "register_icmp");
    PFN_do_echo_req      doEchoReq        = (PFN_do_echo_req)GetProcAddress(iphlpapi, "do_echo_req");
    PFN_do_echo_rep      doEchoRep        = (PFN_do_echo_rep)GetProcAddress(iphlpapi, "do_echo_rep");
    MEMORY_BASIC_INFORMATION region;
    WCHAR modulePath[260];
    TEST_IP_OPTIONS options;
    TEST_ECHO_REPLY *reply = (TEST_ECHO_REPLY *)g_replyBuffer;
    HANDLE icmp, event;
    DWORD replies, error, wait, i;
    int missing = 0;

    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        if (GetProcAddress(iphlpapi, names[i]) == NULL) missing++;
    Verdict(missing == 0, "icmp-export");
    EmitResult("missing", (DWORD)missing, 0);
    if (icmpCreateFile != NULL &&
        VirtualQuery((LPCVOID)icmpCreateFile, &region, sizeof(region)) == sizeof(region) &&
        GetModuleFileNameW((HMODULE)region.AllocationBase, modulePath, 260) != 0) {
        Emit(" implemented by "); EmitWide(modulePath);
    }
    Emit("\r\n");
    if (missing != 0) return;

    icmp = icmpCreateFile();
    Verdict(icmp != INVALID_HANDLE_VALUE && icmp != NULL, "icmp-create");
    Emit("\r\n");
    if (icmp == INVALID_HANDLE_VALUE || icmp == NULL) return;

    /* IcmpSendEcho to 127.0.0.1, plain and with options (TTL 7, don't fragment) */
    ClearReplyBuffer(); SetLastError(LAST_ERROR_MARK);
    replies = icmpSendEcho(icmp, Ipv4Value(127, 0, 0, 1), (PVOID)kEchoData, ECHO_DATA_BYTES, NULL,
                           g_replyBuffer, REPLY_BUFFER_BYTES, ECHO_TIMEOUT_MS);
    error = GetLastError();
    Verdict(LoopbackReplyGood(replies), "icmp-echo-loopback");
    EmitReply(replies, error); Emit("\r\n");
    options.Ttl = 7; options.Tos = 0; options.Flags = IP_FLAG_DF_; options.OptionsSize = 0; options.OptionsData = NULL;
    ClearReplyBuffer();
    replies = icmpSendEcho(icmp, Ipv4Value(127, 0, 0, 1), (PVOID)kEchoData, ECHO_DATA_BYTES, &options,
                           g_replyBuffer, REPLY_BUFFER_BYTES, ECHO_TIMEOUT_MS);
    Verdict(LoopbackReplyGood(replies), "icmp-echo-options");
    EmitReply(replies, GetLastError()); Emit("\r\n");

    /* a reply buffer one byte smaller than one reply */
    SetLastError(LAST_ERROR_MARK);
    replies = icmpSendEcho(icmp, Ipv4Value(127, 0, 0, 1), (PVOID)kEchoData, ECHO_DATA_BYTES, NULL,
                           g_replyBuffer, sizeof(TEST_ECHO_REPLY) - 1, ECHO_TIMEOUT_MS);
    error = GetLastError();
    Verdict(replies == 0 && error == ERROR_INSUFFICIENT_BUFFER_, "icmp-echo-small-buffer");
    EmitReply(replies, error); Emit("\r\n");

    /* IcmpSendEcho2: synchronous, with an event, with an APC routine */
    ClearReplyBuffer();
    replies = icmpSendEcho2(icmp, NULL, NULL, NULL, Ipv4Value(127, 0, 0, 1), (PVOID)kEchoData, ECHO_DATA_BYTES,
                            NULL, g_replyBuffer, REPLY_BUFFER_BYTES, ECHO_TIMEOUT_MS);
    Verdict(LoopbackReplyGood(replies), "icmp-echo2-sync");
    EmitReply(replies, GetLastError()); Emit("\r\n");

    event = CreateEventW(NULL, FALSE, FALSE, NULL);
    ClearReplyBuffer(); SetLastError(LAST_ERROR_MARK);
    replies = icmpSendEcho2(icmp, event, NULL, NULL, Ipv4Value(127, 0, 0, 1), (PVOID)kEchoData, ECHO_DATA_BYTES,
                            NULL, g_replyBuffer, REPLY_BUFFER_BYTES, ECHO_TIMEOUT_MS);
    error = GetLastError();
    wait = WaitForSingleObject(event, ECHO_TIMEOUT_MS + 2000);
    i = replies == 0 && error == ERROR_IO_PENDING_ && wait == WAIT_OBJECT_0_
        ? icmpParseReplies(g_replyBuffer, REPLY_BUFFER_BYTES) : 0;
    Verdict(replies == 0 && error == ERROR_IO_PENDING_ && wait == WAIT_OBJECT_0_ && LoopbackReplyGood(i),
            "icmp-echo2-event");
    EmitReply(i, error); Emit(" wait="); EmitDecimal(wait); Emit("\r\n");
    CloseHandle(event);

    g_apcCalls = 0; g_apcContextSeen = NULL;
    ClearReplyBuffer(); SetLastError(LAST_ERROR_MARK);
    replies = icmpSendEcho2(icmp, NULL, (PVOID)EchoApc, (PVOID)g_replyBuffer, Ipv4Value(127, 0, 0, 1),
                            (PVOID)kEchoData, ECHO_DATA_BYTES, NULL, g_replyBuffer, REPLY_BUFFER_BYTES,
                            ECHO_TIMEOUT_MS);
    error = GetLastError();
    wait = SleepEx(ECHO_TIMEOUT_MS + 2000, TRUE);
    i = g_apcCalls == 1 ? icmpParseReplies(g_replyBuffer, REPLY_BUFFER_BYTES) : 0;
    Verdict(replies == 0 && error == ERROR_IO_PENDING_ && wait == WAIT_IO_COMPLETION_ && g_apcCalls == 1 &&
            g_apcContextSeen == (PVOID)g_replyBuffer && LoopbackReplyGood(i), "icmp-echo2-apc");
    EmitReply(i, error); Emit(" apc-calls="); EmitDecimal((DWORD)g_apcCalls); Emit("\r\n");

    /* the parser on a buffer that holds no reply */
    ClearReplyBuffer();
    reply->Status = IP_REQ_TIMED_OUT_; reply->Reserved = 0;
    SetLastError(LAST_ERROR_MARK);
    replies = icmpParseReplies(g_replyBuffer, REPLY_BUFFER_BYTES);
    error = GetLastError();
    Verdict(replies == 0 && error == IP_REQ_TIMED_OUT_, "icmp-parse-no-reply");
    EmitReply(replies, error); Emit("\r\n");
    reply->Status = IP_NEGOTIATING_IPSEC_; reply->Reserved = 0;
    replies = icmpParseReplies(g_replyBuffer, REPLY_BUFFER_BYTES);
    error = GetLastError();
    Verdict(replies == 0 && error == IP_DEST_HOST_UNREACHABLE_ && reply->Status == IP_DEST_HOST_UNREACHABLE_,
            "icmp-parse-ipsec");
    EmitReply(replies, error); Emit("\r\n");
    SetLastError(LAST_ERROR_MARK);
    replies = icmpParseReplies(NULL, REPLY_BUFFER_BYTES);
    Verdict(replies == 0 && GetLastError() == LAST_ERROR_MARK, "icmp-parse-null");
    Emit("\r\n");

    Verdict(icmpCloseHandle(icmp), "icmp-close");
    Emit("\r\n");

    /* IPv6: no stack, no \Device\Ip6 */
    if (!ipv6) {
        SetLastError(LAST_ERROR_MARK);
        icmp = icmp6CreateFile();
        error = GetLastError();
        Verdict(icmp == INVALID_HANDLE_VALUE && error == ERROR_FILE_NOT_FOUND_, "icmp6-create-no-stack");
        Emit(" error="); EmitDecimal(error); Emit("\r\n");
    }

    /* register_icmp / do_echo_req / do_echo_rep */
    icmp = registerIcmp();
    if (icmp != INVALID_HANDLE_VALUE && icmp != NULL && icmp != (HANDLE)(LONG_PTR)-3) {
        static BYTE received[64];
        int result = -1, ttl = -1, precedence = -1, tos = -1, dontFragment = -1, optionsSize = 0;
        DWORD request = doEchoReq(icmp, Ipv4Value(127, 0, 0, 1), (PVOID)kEchoData, ECHO_DATA_BYTES, NULL, 0,
                                  0, 0, 0, 0);
        DWORD answer = doEchoRep(icmp, received, (int)sizeof(received), &result, &ttl, &precedence, &tos,
                                 &dontFragment, NULL, &optionsSize);
        DWORD again;
        BOOL same = TRUE;
        for (i = 0; i < ECHO_DATA_BYTES; i++) if (received[i] != (BYTE)kEchoData[i]) same = FALSE;
        SetLastError(LAST_ERROR_MARK);
        again = doEchoRep(icmp, received, (int)sizeof(received), &result, &ttl, &precedence, &tos,
                          &dontFragment, NULL, &optionsSize);
        error = GetLastError();
        Verdict(request == 0 && answer == 0 && result == 0 && same && ttl > 0 && again == (DWORD)-1 && error == 1,
                "icmp-do-echo");
        Emit(" req="); EmitDecimal(request); Emit(" rep="); EmitDecimal(answer);
        Emit(" result="); EmitDecimal((DWORD)result); Emit(" again-error="); EmitDecimal(error); Emit("\r\n");
        icmpCloseHandle(icmp);
    } else {
        Verdict(FALSE, "icmp-do-echo");
        Emit(" register_icmp failed\r\n");
    }
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static int RunChecks(void)
{
    static const WCHAR iphlpapiName[] = { 'i','p','h','l','p','a','p','i','.','d','l','l', 0 };
    HMODULE iphlpapi = LoadLibraryW(iphlpapiName);
    PFN_GetBestInterface getBestInterface;
    PFN_GetBestInterfaceEx getBestInterfaceEx;
    SOCKET_ADDRESS_BUFFER address;
    MEMORY_BASIC_INFORMATION region;
    WCHAR modulePath[260];
    DWORD result, index, expectedResult, expectedIndex;
    BOOL ipv6;

    Emit("IPHLP: START\r\n");
    getBestInterface = iphlpapi ? (PFN_GetBestInterface)GetProcAddress(iphlpapi, "GetBestInterface") : NULL;
    getBestInterfaceEx = iphlpapi ? (PFN_GetBestInterfaceEx)GetProcAddress(iphlpapi, "GetBestInterfaceEx") : NULL;
    Verdict(getBestInterface != NULL && getBestInterfaceEx != NULL, "export");
    if (getBestInterfaceEx != NULL &&
        VirtualQuery((LPCVOID)getBestInterfaceEx, &region, sizeof(region)) == sizeof(region) &&
        GetModuleFileNameW((HMODULE)region.AllocationBase, modulePath, 260) != 0) {
        Emit(" implemented by "); EmitWide(modulePath);
    }
    Emit("\r\n");
    if (getBestInterface == NULL || getBestInterfaceEx == NULL) goto done;

    /* IPv4: exactly GetBestInterface's answer, for a local and a remote destination */
    {
        static const BYTE destinations[2][4] = { { 127, 0, 0, 1 }, { 192, 0, 2, 1 } };
        int which;
        for (which = 0; which < 2; which++) {
            const BYTE *d = destinations[which];
            expectedIndex = UNTOUCHED_INDEX;
            expectedResult = getBestInterface(Ipv4Value(d[0], d[1], d[2], d[3]), &expectedIndex);
            Ipv4(&address, d[0], d[1], d[2], d[3]);
            index = UNTOUCHED_INDEX;
            result = getBestInterfaceEx(&address, &index);
            Verdict(result == expectedResult && index == expectedIndex, which == 0 ? "ipv4 127.0.0.1" : "ipv4 192.0.2.1");
            EmitResult("ex", result, index); EmitResult("GetBestInterface", expectedResult, expectedIndex);
            Emit("\r\n");
        }
    }
    Ipv4(&address, 127, 0, 0, 1);
    expectedResult = getBestInterface(Ipv4Value(127, 0, 0, 1), NULL);
    result = getBestInterfaceEx(&address, NULL);
    Verdict(result == expectedResult, "ipv4-no-index");
    EmitResult("ex", result, 0); EmitResult("GetBestInterface", expectedResult, 0); Emit("\r\n");

    /* ::ffff:127.0.0.1 is 127.0.0.1 */
    expectedIndex = UNTOUCHED_INDEX;
    expectedResult = getBestInterface(Ipv4Value(127, 0, 0, 1), &expectedIndex);
    Ipv6(&address, TRUE, 127, 0, 0, 1);
    index = UNTOUCHED_INDEX;
    result = getBestInterfaceEx(&address, &index);
    Verdict(result == expectedResult && index == expectedIndex, "ipv4-mapped");
    EmitResult("ex", result, index); Emit("\r\n");

    /* ::1 needs the IPv6 stack */
    ipv6 = HasIpv6Stack();
    Ipv6(&address, FALSE, 0, 0, 0, 0);
    index = UNTOUCHED_INDEX;
    result = getBestInterfaceEx(&address, &index);
    Verdict(ipv6 ? result == NO_ERROR_ : (result == ERROR_NOT_SUPPORTED_ && index == UNTOUCHED_INDEX), "ipv6 ::1");
    Emit(ipv6 ? " (IPv6 stack present)" : " (no IPv6 stack)");
    EmitResult("ex", result, index); Emit("\r\n");
    result = getBestInterfaceEx(&address, NULL);
    Verdict(result == ERROR_INVALID_PARAMETER, "ipv6-no-index");
    EmitResult("ex", result, 0); Emit("\r\n");

    /* bad arguments */
    {
        DWORD nullAddress = getBestInterfaceEx(NULL, &index), unspecified, ipx;
        Clear(&address);
        address.Bytes[0] = AF_UNSPEC_;
        unspecified = getBestInterfaceEx(&address, &index);
        address.Bytes[0] = AF_IPX_;
        ipx = getBestInterfaceEx(&address, &index);
        Verdict(nullAddress == ERROR_INVALID_PARAMETER && unspecified == ERROR_INVALID_PARAMETER &&
                ipx == ERROR_INVALID_PARAMETER, "bad-arguments");
        EmitResult("null", nullAddress, 0); EmitResult("unspec", unspecified, 0); EmitResult("ipx", ipx, 0);
        Emit("\r\n");
    }

    CheckIcmp(iphlpapi, ipv6);

done:
    Emit("IPHLP: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed); Emit("\r\n");
    return g_failed;
}

void __stdcall start(void) { ExitProcess((UINT)RunChecks()); }
