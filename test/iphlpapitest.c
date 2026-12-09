/*===========================================================================
  iphlpapitest.c -- on-target test of Windows XP's GetBestInterfaceEx through
                    the installed iphlpapi.dll (Windows 2000 + ExWrapper:
                    ExWsock).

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
      ERROR_INVALID_PARAMETER.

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

done:
    Emit("IPHLP: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed); Emit("\r\n");
    return g_failed;
}

void __stdcall start(void) { ExitProcess((UINT)RunChecks()); }
