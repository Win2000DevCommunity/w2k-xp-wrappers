/*===========================================================================
  httpapitest.c -- HTTPAPIT.EXE: on-target test of Windows XP's HTTP Server
                   API on Windows 2000 + ExWrapper (Windows XP SP3's
                   httpapi.dll and http.sys from the user's XP media, the
                   "HTTP" service, the kernel exports http.sys imports from
                   ExNtos.sys) and on Windows XP SP3 (its own). Both must give
                   Windows XP's answers.

  The checks:
    http-service         the HTTP driver's service is there and running, or
                         starts (httpapi.dll starts it the same way when it
                         first opens the driver): its state, and the service
                         controller's error when it does not start (the
                         driver's DriverEntry status reaches it as a Win32
                         error) -- so a failed start says why;
    load                 httpapi.dll and its routines;
    initialize           HttpInitialize(1.0, server and configuration) -- on
                         Windows 2000 it starts the HTTP driver, which loads
                         only when the kernel exports what it imports;
    urlacl-*             a URL reservation set (HttpSetServiceConfiguration,
                         an SDDL granting Everyone), queried back
                         (HttpQueryServiceConfiguration: the same prefix and
                         SDDL), deleted, and gone (ERROR_FILE_NOT_FOUND) -- the
                         configuration WCF's registration (ServiceModelReg)
                         writes for http://+:80/Temporary_Listen_Addresses/;
    queue / add-url      a request queue (HttpCreateHttpHandle) listening on
                         http://127.0.0.1:<port>/xpktest/ (HttpAddUrl);
    request-*            a Winsock client sends "GET /xpktest/hello?x=1" over
                         the loopback; HttpReceiveHttpRequest gives the verb,
                         the raw URL and the cooked path;
    response-*           HttpSendHttpResponse answers 200 with a body; the
                         client reads the status line and the body;
    cleanup              HttpRemoveUrl, the queue closed, HttpTerminate.
  One "HTTPAPI: PASS|FAIL <check> <value>" line per check (console and COM1)
  and "HTTPAPI: RESULT pass=<n> fail=<m>" at the end; the exit code is the
  number of failures.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) HANDLE  WINAPI OpenServiceW(HANDLE, LPCWSTR, DWORD);
__declspec(dllimport) BOOL    WINAPI StartServiceW(HANDLE, DWORD, LPCWSTR *);
__declspec(dllimport) BOOL    WINAPI QueryServiceStatus(HANDLE, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseServiceHandle(HANDLE);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, PVOID, PVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI GetExitCodeThread(HANDLE, PDWORD);
__declspec(dllimport) int     WINAPI WSAStartup(WORD, PVOID);
__declspec(dllimport) int     WINAPI WSACleanup(void);
__declspec(dllimport) ULONG_PTR WINAPI socket(int, int, int);
__declspec(dllimport) int     WINAPI connect(ULONG_PTR, const void *, int);
__declspec(dllimport) int     WINAPI send(ULONG_PTR, const char *, int, int);
__declspec(dllimport) int     WINAPI recv(ULONG_PTR, char *, int, int);
__declspec(dllimport) int     WINAPI closesocket(ULONG_PTR);
__declspec(dllimport) USHORT  WINAPI htons(USHORT);
__declspec(dllimport) ULONG   WINAPI inet_addr(const char *);

#define STD_OUTPUT_HANDLE_      ((DWORD)-11)
#define GENERIC_WRITE_          0x40000000UL
#define OPEN_EXISTING_          3UL
#define INVALID_HANDLE_VALUE_   ((HANDLE)(LONG_PTR)-1)
#define INVALID_SOCKET_         ((ULONG_PTR)~(ULONG_PTR)0)
#define WAIT_OBJECT_0_          0UL
#define NO_ERROR_               0UL
#define ERROR_FILE_NOT_FOUND_   2UL
#define AF_INET_                2
#define SOCK_STREAM_            1
#define IPPROTO_TCP_            6

/* The HTTP Server API, version 1.0 (http.h). */
#define HTTP_INITIALIZE_SERVER          0x00000001UL
#define HTTP_INITIALIZE_CONFIG          0x00000002UL
#define HTTP_SERVICE_CONFIG_URLACL_INFO 2           /* HttpServiceConfigUrlAclInfo     */
#define HTTP_SERVICE_CONFIG_QUERY_EXACT 0           /* HttpServiceConfigQueryExact     */
#define HTTP_VERB_GET                   4           /* HttpVerbGET                     */
#define HTTP_DATA_CHUNK_FROM_MEMORY     0           /* HttpDataChunkFromMemory         */
#define HTTP_HEADER_CONTENT_TYPE        12          /* HttpHeaderContentType (response) */
#define HTTP_NULL_ID                    0ULL

typedef struct { USHORT Major, Minor; } HTTPAPI_VERSION_;
typedef struct { PWSTR UrlPrefix; PWSTR StringSecurityDescriptor; } HTTP_URLACL_SET_;
typedef struct { int QueryDesc; PWSTR UrlPrefix; DWORD Token; } HTTP_URLACL_QUERY_;

/* HTTP_REQUEST_V1 (x86): what the test reads of it. */
#define REQUEST_ID_OFFSET               0x10        /* HTTP_REQUEST_ID RequestId        */
#define REQUEST_VERB_OFFSET             0x24        /* HTTP_VERB Verb                   */
#define REQUEST_RAW_URL_LENGTH_OFFSET   0x2A        /* USHORT RawUrlLength              */
#define REQUEST_RAW_URL_OFFSET          0x30        /* PCSTR pRawUrl                    */
#define REQUEST_ABS_PATH_LENGTH_OFFSET  0x38        /* CookedUrl.AbsPathLength (bytes)  */
#define REQUEST_ABS_PATH_OFFSET         0x44        /* CookedUrl.pAbsPath               */

/* HTTP_DATA_CHUNK (x86, 32 bytes): the type, then the union at offset 8. */
typedef struct { int DataChunkType; ULONG Pad; PVOID Buffer; ULONG BufferLength; ULONG Rest[4]; } HTTP_DATA_CHUNK_;
/* HTTP_RESPONSE_V1 (x86, 0x118 bytes). */
typedef struct {
    ULONG   Flags;
    USHORT  VersionMajor, VersionMinor;
    USHORT  StatusCode;
    USHORT  ReasonLength;
    PCSTR   Reason;
    USHORT  UnknownHeaderCount; USHORT Pad1;
    PVOID   UnknownHeaders;
    USHORT  TrailerCount; USHORT Pad2;
    PVOID   Trailers;
    struct { USHORT RawValueLength; USHORT Pad; PCSTR RawValue; } KnownHeaders[30];
    USHORT  EntityChunkCount; USHORT Pad3;
    HTTP_DATA_CHUNK_ *EntityChunks;
} HTTP_RESPONSE_;

typedef ULONG (WINAPI *PFN_HttpInitialize)(HTTPAPI_VERSION_ version, ULONG flags, PVOID reserved);
typedef ULONG (WINAPI *PFN_HttpTerminate)(ULONG flags, PVOID reserved);
typedef ULONG (WINAPI *PFN_HttpSetServiceConfiguration)(HANDLE service, int configId, PVOID config, ULONG length,
                                                        PVOID overlapped);
typedef ULONG (WINAPI *PFN_HttpQueryServiceConfiguration)(HANDLE service, int configId, PVOID input, ULONG inputLength,
                                                          PVOID output, ULONG outputLength, PULONG returned,
                                                          PVOID overlapped);
typedef ULONG (WINAPI *PFN_HttpDeleteServiceConfiguration)(HANDLE service, int configId, PVOID config, ULONG length,
                                                           PVOID overlapped);
typedef ULONG (WINAPI *PFN_HttpCreateHttpHandle)(HANDLE *queue, ULONG reserved);
typedef ULONG (WINAPI *PFN_HttpAddUrl)(HANDLE queue, PCWSTR url, PVOID reserved);
typedef ULONG (WINAPI *PFN_HttpRemoveUrl)(HANDLE queue, PCWSTR url);
typedef ULONG (WINAPI *PFN_HttpReceiveHttpRequest)(HANDLE queue, ULONGLONG requestId, ULONG flags, PVOID buffer,
                                                   ULONG bufferLength, PULONG received, PVOID overlapped);
typedef ULONG (WINAPI *PFN_HttpSendHttpResponse)(HANDLE queue, ULONGLONG requestId, ULONG flags,
                                                 HTTP_RESPONSE_ *response, PVOID reserved1, PULONG bytesSent,
                                                 PVOID reserved2, ULONG reserved3, PVOID overlapped, PVOID reserved4);

static PFN_HttpInitialize                  g_httpInitialize;
static PFN_HttpTerminate                   g_httpTerminate;
static PFN_HttpSetServiceConfiguration     g_httpSetServiceConfiguration;
static PFN_HttpQueryServiceConfiguration   g_httpQueryServiceConfiguration;
static PFN_HttpDeleteServiceConfiguration  g_httpDeleteServiceConfiguration;
static PFN_HttpCreateHttpHandle            g_httpCreateHttpHandle;
static PFN_HttpAddUrl                      g_httpAddUrl;
static PFN_HttpRemoveUrl                   g_httpRemoveUrl;
static PFN_HttpReceiveHttpRequest          g_httpReceiveHttpRequest;
static PFN_HttpSendHttpResponse            g_httpSendHttpResponse;

#define TEST_PORT               8732
#define RESPONSE_BODY           "XPKTEST-HTTP-OK"
static WCHAR kReservedPrefix[] = { 'h','t','t','p',':','/','/','+',':','8','7','3','1','/','x','p','k','t','e','s','t','/', 0 };
static WCHAR kEveryoneSddl[] = { 'D',':','(','A',';',';','G','X',';',';',';','W','D',')', 0 };
static WCHAR kListenUrl[] = { 'h','t','t','p',':','/','/','1','2','7','.','0','.','0','.','1',':','8','7','3','2',
                              '/','x','p','k','t','e','s','t','/', 0 };

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as the other on-target tests).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE_;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE_) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE_) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE_), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitUnsigned(DWORD value)
{
    char text[11];
    int position = 10;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void Verdict(BOOL passed, const char *check, DWORD value)
{
    if (passed) g_passed++; else g_failed++;
    Emit(passed ? "HTTPAPI: PASS " : "HTTPAPI: FAIL ");
    Emit(check);
    Emit(" ");
    EmitUnsigned(value);
    Emit("\n");
}

static BOOL WideEqual(PCWSTR a, PCWSTR b)
{
    DWORD i = 0;
    if (a == NULL || b == NULL) return FALSE;
    while (a[i] && a[i] == b[i]) i++;
    return a[i] == b[i];
}

static BOOL TextStartsWith(const char *text, DWORD length, const char *prefix)
{
    DWORD i;
    for (i = 0; prefix[i] != 0; i++) if (i >= length || text[i] != prefix[i]) return FALSE;
    return TRUE;
}

static BOOL TextContains(const char *text, DWORD length, const char *piece)
{
    DWORD start;
    for (start = 0; start < length; start++)
        if (TextStartsWith(text + start, length - start, piece)) return TRUE;
    return FALSE;
}

/*---------------------------------------------------------------------------
  The server thread: one request, one response.
---------------------------------------------------------------------------*/
static HANDLE g_queue;
static __declspec(align(8)) BYTE g_requestBuffer[8192];

static DWORD WINAPI ServerThread(PVOID parameter)
{
    static const char reason[] = "OK", contentType[] = "text/plain", body[] = RESPONSE_BODY;
    HTTP_RESPONSE_ response;
    HTTP_DATA_CHUNK_ chunk;
    ULONG received = 0, sent = 0, result;
    ULONGLONG requestId;
    BYTE *request = g_requestBuffer;
    DWORD i;
    (void)parameter;

    result = g_httpReceiveHttpRequest(g_queue, HTTP_NULL_ID, 0, request, sizeof(g_requestBuffer), &received, NULL);
    Verdict(result == NO_ERROR_ && received != 0, "request-received", result);
    if (result != NO_ERROR_) return 1;
    {
        const char *rawUrl = *(const char **)(request + REQUEST_RAW_URL_OFFSET);
        USHORT rawUrlLength = *(USHORT *)(request + REQUEST_RAW_URL_LENGTH_OFFSET);
        PCWSTR absPath = *(PCWSTR *)(request + REQUEST_ABS_PATH_OFFSET);
        static WCHAR expectedPath[] = { '/','x','p','k','t','e','s','t','/','h','e','l','l','o', 0 };
        BOOL pathMatches = TRUE;
        Verdict(*(int *)(request + REQUEST_VERB_OFFSET) == HTTP_VERB_GET, "request-verb",
                (DWORD)*(int *)(request + REQUEST_VERB_OFFSET));
        Verdict(rawUrl != NULL && rawUrlLength == 18 && TextStartsWith(rawUrl, rawUrlLength, "/xpktest/hello?x=1"),
                "request-raw-url", rawUrlLength);
        for (i = 0; absPath != NULL && expectedPath[i] != 0; i++) if (absPath[i] != expectedPath[i]) pathMatches = FALSE;
        Verdict(absPath != NULL && pathMatches && *(USHORT *)(request + REQUEST_ABS_PATH_LENGTH_OFFSET) == 28,
                "request-cooked-path", *(USHORT *)(request + REQUEST_ABS_PATH_LENGTH_OFFSET));
    }
    requestId = *(ULONGLONG *)(request + REQUEST_ID_OFFSET);

    for (i = 0; i < sizeof(response); i++) ((BYTE *)&response)[i] = 0;
    for (i = 0; i < sizeof(chunk); i++) ((BYTE *)&chunk)[i] = 0;
    response.VersionMajor = 1;
    response.VersionMinor = 1;
    response.StatusCode = 200;
    response.Reason = reason;
    response.ReasonLength = (USHORT)(sizeof(reason) - 1);
    response.KnownHeaders[HTTP_HEADER_CONTENT_TYPE].RawValue = contentType;
    response.KnownHeaders[HTTP_HEADER_CONTENT_TYPE].RawValueLength = (USHORT)(sizeof(contentType) - 1);
    chunk.DataChunkType = HTTP_DATA_CHUNK_FROM_MEMORY;
    chunk.Buffer = (PVOID)body;
    chunk.BufferLength = sizeof(body) - 1;
    response.EntityChunkCount = 1;
    response.EntityChunks = &chunk;
    result = g_httpSendHttpResponse(g_queue, requestId, 0, &response, NULL, &sent, NULL, 0, NULL, NULL);
    Verdict(result == NO_ERROR_, "response-sent", result);
    return result == NO_ERROR_ ? 0 : 1;
}

/*---------------------------------------------------------------------------
  The client: one request over the loopback.
---------------------------------------------------------------------------*/
static void RunClient(void)
{
    static const char request[] = "GET /xpktest/hello?x=1 HTTP/1.1\r\nHost: 127.0.0.1:8732\r\nConnection: close\r\n\r\n";
    struct { short Family; USHORT Port; ULONG Address; char Zero[8]; } address;
    static char answer[4096];
    DWORD total = 0;
    ULONG_PTR client;
    int got, i;

    client = socket(AF_INET_, SOCK_STREAM_, IPPROTO_TCP_);
    if (client == INVALID_SOCKET_) { Verdict(FALSE, "client-socket", 0); return; }
    address.Family = AF_INET_;
    address.Port = htons(TEST_PORT);
    address.Address = inet_addr("127.0.0.1");
    for (i = 0; i < 8; i++) address.Zero[i] = 0;
    if (connect(client, &address, sizeof(address)) != 0) {
        Verdict(FALSE, "client-connect", 0);
        closesocket(client);
        return;
    }
    send(client, request, sizeof(request) - 1, 0);
    while (total + 1 < sizeof(answer) && (got = recv(client, answer + total, (int)(sizeof(answer) - 1 - total), 0)) > 0)
        total += (DWORD)got;
    answer[total] = 0;
    closesocket(client);
    Verdict(TextStartsWith(answer, total, "HTTP/1.1 200 OK"), "response-status-line", total);
    Verdict(TextContains(answer, total, "\r\n\r\n" RESPONSE_BODY), "response-body", total);
    Verdict(TextContains(answer, total, "Content-Type: text/plain"), "response-content-type", total);
}

/*---------------------------------------------------------------------------
  The URL reservation round trip.
---------------------------------------------------------------------------*/
static void TestUrlReservation(void)
{
    HTTP_URLACL_SET_ set;
    HTTP_URLACL_QUERY_ query;
    static __declspec(align(8)) BYTE answer[1024];
    ULONG result, returned = 0;

    set.UrlPrefix = kReservedPrefix;
    set.StringSecurityDescriptor = kEveryoneSddl;
    /* A reservation left by an interrupted run goes first. */
    g_httpDeleteServiceConfiguration(NULL, HTTP_SERVICE_CONFIG_URLACL_INFO, &set, sizeof(set), NULL);
    result = g_httpSetServiceConfiguration(NULL, HTTP_SERVICE_CONFIG_URLACL_INFO, &set, sizeof(set), NULL);
    Verdict(result == NO_ERROR_, "urlacl-set", result);

    query.QueryDesc = HTTP_SERVICE_CONFIG_QUERY_EXACT;
    query.UrlPrefix = kReservedPrefix;
    query.Token = 0;
    result = g_httpQueryServiceConfiguration(NULL, HTTP_SERVICE_CONFIG_URLACL_INFO, &query, sizeof(query), answer,
                                             sizeof(answer), &returned, NULL);
    Verdict(result == NO_ERROR_ && WideEqual(((HTTP_URLACL_SET_ *)answer)->UrlPrefix, kReservedPrefix),
            "urlacl-query-prefix", result);
    Verdict(result == NO_ERROR_ && WideEqual(((HTTP_URLACL_SET_ *)answer)->StringSecurityDescriptor, kEveryoneSddl),
            "urlacl-query-sddl", returned);

    result = g_httpDeleteServiceConfiguration(NULL, HTTP_SERVICE_CONFIG_URLACL_INFO, &set, sizeof(set), NULL);
    Verdict(result == NO_ERROR_, "urlacl-delete", result);
    result = g_httpQueryServiceConfiguration(NULL, HTTP_SERVICE_CONFIG_URLACL_INFO, &query, sizeof(query), answer,
                                             sizeof(answer), &returned, NULL);
    Verdict(result == ERROR_FILE_NOT_FOUND_, "urlacl-gone", result);
}

/*---------------------------------------------------------------------------
  The "HTTP" driver service, started as httpapi.dll starts it
  (HttpApiTryToStartDriver: SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS |
  SERVICE_START, StartService unless it runs; "already running" is fine).
---------------------------------------------------------------------------*/
#define SC_MANAGER_CONNECT_            0x0001UL
#define SERVICE_QUERY_STATUS_          0x0004UL
#define SERVICE_START_                 0x0010UL
#define SERVICE_RUNNING_               4UL
#define ERROR_SERVICE_ALREADY_RUNNING_ 1056UL

typedef struct {
    DWORD serviceType, currentState, controlsAccepted, win32ExitCode, serviceSpecificExitCode, checkPoint, waitHint;
} SERVICE_STATUS_;

static void TestHttpService(void)
{
    static const WCHAR serviceName[] = { 'H','T','T','P', 0 };
    SERVICE_STATUS_ status;
    HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT_), service;
    DWORD error = 0;
    BOOL running = FALSE;

    if (manager == NULL) {
        Verdict(FALSE, "http-service-manager", GetLastError());
        return;
    }
    service = OpenServiceW(manager, serviceName, SERVICE_QUERY_STATUS_ | SERVICE_START_);
    if (service == NULL) {
        Verdict(FALSE, "http-service-present", GetLastError());
        CloseServiceHandle(manager);
        return;
    }
    if (QueryServiceStatus(service, &status) && status.currentState == SERVICE_RUNNING_) {
        running = TRUE;
    } else if (StartServiceW(service, 0, NULL)) {
        running = TRUE;
    } else {
        error = GetLastError();
        running = error == ERROR_SERVICE_ALREADY_RUNNING_;
        if (QueryServiceStatus(service, &status) && status.win32ExitCode != 0)
            Verdict(running, "http-service-exit-code", status.win32ExitCode);
    }
    Verdict(running, "http-service", error);
    CloseServiceHandle(service);
    CloseServiceHandle(manager);
}

void __stdcall start(void)
{
    static const WCHAR httpapiName[] = { 'h','t','t','p','a','p','i','.','d','l','l', 0 };
    HTTPAPI_VERSION_ version;
    HMODULE httpapi;
    BYTE winsockData[400];
    HANDLE server;
    DWORD serverExit = 1;
    ULONG result;

    TestHttpService();
    httpapi = LoadLibraryW(httpapiName);
    Verdict(httpapi != NULL, "load", httpapi != NULL ? 0 : GetLastError());
    if (httpapi == NULL) goto done;
    g_httpInitialize = (PFN_HttpInitialize)GetProcAddress(httpapi, "HttpInitialize");
    g_httpTerminate = (PFN_HttpTerminate)GetProcAddress(httpapi, "HttpTerminate");
    g_httpSetServiceConfiguration = (PFN_HttpSetServiceConfiguration)GetProcAddress(httpapi, "HttpSetServiceConfiguration");
    g_httpQueryServiceConfiguration =
        (PFN_HttpQueryServiceConfiguration)GetProcAddress(httpapi, "HttpQueryServiceConfiguration");
    g_httpDeleteServiceConfiguration =
        (PFN_HttpDeleteServiceConfiguration)GetProcAddress(httpapi, "HttpDeleteServiceConfiguration");
    g_httpCreateHttpHandle = (PFN_HttpCreateHttpHandle)GetProcAddress(httpapi, "HttpCreateHttpHandle");
    g_httpAddUrl = (PFN_HttpAddUrl)GetProcAddress(httpapi, "HttpAddUrl");
    g_httpRemoveUrl = (PFN_HttpRemoveUrl)GetProcAddress(httpapi, "HttpRemoveUrl");
    g_httpReceiveHttpRequest = (PFN_HttpReceiveHttpRequest)GetProcAddress(httpapi, "HttpReceiveHttpRequest");
    g_httpSendHttpResponse = (PFN_HttpSendHttpResponse)GetProcAddress(httpapi, "HttpSendHttpResponse");
    Verdict(g_httpInitialize && g_httpTerminate && g_httpSetServiceConfiguration && g_httpQueryServiceConfiguration &&
            g_httpDeleteServiceConfiguration && g_httpCreateHttpHandle && g_httpAddUrl && g_httpRemoveUrl &&
            g_httpReceiveHttpRequest && g_httpSendHttpResponse, "routines", 0);
    if (!g_httpInitialize || !g_httpSendHttpResponse || !g_httpReceiveHttpRequest || !g_httpTerminate) goto done;

    version.Major = 1;
    version.Minor = 0;
    result = g_httpInitialize(version, HTTP_INITIALIZE_SERVER | HTTP_INITIALIZE_CONFIG, NULL);
    Verdict(result == NO_ERROR_, "initialize", result);
    if (result != NO_ERROR_) goto done;

    TestUrlReservation();

    result = g_httpCreateHttpHandle(&g_queue, 0);
    Verdict(result == NO_ERROR_, "queue", result);
    if (result == NO_ERROR_) {
        result = g_httpAddUrl(g_queue, kListenUrl, NULL);
        Verdict(result == NO_ERROR_, "add-url", result);
        if (result == NO_ERROR_ && WSAStartup(0x0202, winsockData) == 0) {
            server = CreateThread(NULL, 0, (PVOID)ServerThread, NULL, 0, NULL);
            if (server != NULL) {
                RunClient();
                Verdict(WaitForSingleObject(server, 30000) == WAIT_OBJECT_0_ && GetExitCodeThread(server, &serverExit) &&
                        serverExit == 0, "server-done", serverExit);
                CloseHandle(server);
            }
            WSACleanup();
            result = g_httpRemoveUrl(g_queue, kListenUrl);
            Verdict(result == NO_ERROR_, "remove-url", result);
        }
        CloseHandle(g_queue);
    }
    result = g_httpTerminate(HTTP_INITIALIZE_SERVER | HTTP_INITIALIZE_CONFIG, NULL);
    Verdict(result == NO_ERROR_, "terminate", result);
done:
    Emit("HTTPAPI: RESULT pass=");
    EmitUnsigned((DWORD)g_passed);
    Emit(" fail=");
    EmitUnsigned((DWORD)g_failed);
    Emit("\n");
    ExitProcess((UINT)g_failed);
}
