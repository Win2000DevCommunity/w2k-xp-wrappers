/*===========================================================================
  lpcwaitprobe.c -- lab probe (LPCWAIT.EXE): how a waitable LPC port
                    (NtCreateWaitablePort) signals a connection request,
                    on Windows 2000 and on Windows XP.

  Windows XP's NLA service waits on its ports through the thread pool
  (RegisterWaitForSingleObject on the port handle) and, when a wait fires,
  takes one message with NtReplyWaitReceivePortEx and a zero timeout. The
  probe does exactly that with a port of its own and a client thread that
  connects, then the same with a plain WaitForSingleObject, and reports each
  status: whether the wait fires, whether the message is there to receive,
  whether the port stays signalled.

  "LPCWAIT:" lines, console and COM1.
===========================================================================*/
#include "excore.h"

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, PVOID, PVOID, DWORD, DWORD *);
__declspec(dllimport) BOOL    WINAPI RegisterWaitForSingleObject(HANDLE *, HANDLE, PVOID, PVOID, ULONG, ULONG);
__declspec(dllimport) BOOL    WINAPI UnregisterWaitEx(HANDLE, HANDLE);
__declspec(dllimport) BOOL    WINAPI QueueUserWorkItem(PVOID, PVOID, ULONG);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);

#define GENERIC_WRITE_  0x40000000UL
#define OPEN_EXISTING_  3UL

typedef struct _UNICODE_STRING_ { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } UNICODE_STRING_;
typedef struct _OBJECT_ATTRIBUTES_ {
    ULONG Length; HANDLE RootDirectory; UNICODE_STRING_ *ObjectName; ULONG Attributes;
    PVOID SecurityDescriptor; PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;
typedef struct _SECURITY_QOS_ { ULONG Length; ULONG ImpersonationLevel; BOOLEAN ContextTrackingMode;
                                BOOLEAN EffectiveOnly; } SECURITY_QOS_;
/* PORT_MESSAGE (32-bit) and room for 0x30 bytes of data. */
typedef struct _PROBE_MESSAGE {
    USHORT DataLength; USHORT TotalLength; USHORT Type; USHORT DataInfoOffset;
    ULONG  ClientProcessId; ULONG ClientThreadId; ULONG MessageId; ULONG ClientViewSize;
    BYTE   Data[0x30];
} PROBE_MESSAGE;

typedef NTSTATUS (WINAPI *PFN_NtCreateWaitablePort)(HANDLE *, OBJECT_ATTRIBUTES_ *, ULONG, ULONG, ULONG);
typedef NTSTATUS (WINAPI *PFN_NtConnectPort)(HANDLE *, UNICODE_STRING_ *, SECURITY_QOS_ *, PVOID, PVOID, ULONG *,
                                             PVOID, ULONG *);
typedef NTSTATUS (WINAPI *PFN_NtReplyWaitReceivePortEx)(HANDLE, PVOID *, PVOID, PROBE_MESSAGE *, LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *PFN_NtAcceptConnectPort)(HANDLE *, PVOID, PROBE_MESSAGE *, BOOLEAN, PVOID, PVOID);
typedef NTSTATUS (WINAPI *PFN_NtCompleteConnectPort)(HANDLE);
typedef NTSTATUS (WINAPI *PFN_NtRequestWaitReplyPort)(HANDLE, PROBE_MESSAGE *, PROBE_MESSAGE *);
typedef NTSTATUS (WINAPI *PFN_NtReplyPort)(HANDLE, PROBE_MESSAGE *);

static struct {
    PFN_NtCreateWaitablePort     NtCreateWaitablePort;
    PFN_NtConnectPort            NtConnectPort;
    PFN_NtReplyWaitReceivePortEx NtReplyWaitReceivePortEx;
    PFN_NtAcceptConnectPort      NtAcceptConnectPort;
    PFN_NtCompleteConnectPort    NtCompleteConnectPort;
    PFN_NtRequestWaitReplyPort   NtRequestWaitReplyPort;
    PFN_NtReplyPort              NtReplyPort;
} g_nt;

static char  g_line[256];
static DWORD g_lineLength;

static void Out(const char *text)
{
    static const WCHAR port[] = { 'C','O','M','1', 0 };
    while (*text) {
        if (g_lineLength < sizeof(g_line) - 2) g_line[g_lineLength++] = *text;
        if (*text == '\n') {
            DWORD written;
            HANDLE handle = INVALID_HANDLE_VALUE;
            int attempt;
            WriteFile(GetStdHandle((DWORD)-11), g_line, g_lineLength, &written, NULL);
            for (attempt = 0; attempt < 25 && handle == INVALID_HANDLE_VALUE; attempt++) {
                handle = CreateFileW(port, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
                if (handle == INVALID_HANDLE_VALUE) Sleep(4);
            }
            if (handle != INVALID_HANDLE_VALUE) { WriteFile(handle, g_line, g_lineLength, &written, NULL);
                                                  CloseHandle(handle); }
            g_lineLength = 0;
        }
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

static void Report(const char *what, DWORD value)
{
    Out("LPCWAIT: "); Out(what); Out(" "); OutHex(value); Out("\r\n");
}

static WCHAR g_portName[] = { '\\','E','x','w','L','p','c','W','a','i','t','P','r','o','b','e', 0 };
static UNICODE_STRING_ g_name;
static HANDLE g_port;
static HANDLE g_received;           /* set when a receive took the request */
static HANDLE g_connected;          /* set when the client's connect returned */
static DWORD  g_waitFired;

static NTSTATUS Receive(PROBE_MESSAGE *message, LONG milliseconds)
{
    LARGE_INTEGER timeout;
    PVOID context = NULL;
    timeout.QuadPart = (LONGLONG)milliseconds * -10000;
    return g_nt.NtReplyWaitReceivePortEx(g_port, &context, NULL, message, &timeout);
}

/* Take the connection request and accept it. */
static void TakeRequest(const char *where, LONG milliseconds)
{
    PROBE_MESSAGE message;
    HANDLE communication = NULL;
    NTSTATUS status;
    int index;
    for (index = 0; index < (int)sizeof(message); index++) ((BYTE *)&message)[index] = 0;
    status = Receive(&message, milliseconds);
    Out("LPCWAIT: "); Out(where); Out(" receive "); OutHex((DWORD)status); Out(" type "); OutHex(message.Type);
    Out("\r\n");
    if (status == 0) {
        status = g_nt.NtAcceptConnectPort(&communication, NULL, &message, TRUE, NULL, NULL);
        Report("accept", (DWORD)status);
        if (status == 0) Report("complete", (DWORD)g_nt.NtCompleteConnectPort(communication));
        SetEvent(g_received);
    }
}

/* 4. A request after the connection: the server waits on its connection
   port through the pool and answers each message it receives. */
static HANDLE g_requestDone;
static DWORD  g_serverMessages;

static void ServeOne(const char *where, LONG milliseconds)
{
    PROBE_MESSAGE message;
    HANDLE communication = NULL;
    NTSTATUS status;
    int index;
    for (index = 0; index < (int)sizeof(message); index++) ((BYTE *)&message)[index] = 0;
    status = Receive(&message, milliseconds);
    Out("LPCWAIT: "); Out(where); Out(" receive "); OutHex((DWORD)status); Out(" type "); OutHex(message.Type);
    Out("\r\n");
    if (status != 0) return;
    g_serverMessages++;
    if (message.Type == 10) {                      /* LPC_CONNECTION_REQUEST */
        status = g_nt.NtAcceptConnectPort(&communication, NULL, &message, TRUE, NULL, NULL);
        Report("server accept", (DWORD)status);
        if (status == 0) Report("server complete", (DWORD)g_nt.NtCompleteConnectPort(communication));
    } else if (message.Type == 1) {                /* LPC_REQUEST */
        Report("server reply", (DWORD)g_nt.NtReplyPort(g_port, &message));
    }
}

static VOID WINAPI ServerWaitCallback(PVOID context, BOOLEAN timedOut)
{
    (void)context; (void)timedOut;
    ServeOne("server-pool-wait zero-timeout", 0);
}

static DWORD WINAPI RequestThread(PVOID unused)
{
    SECURITY_QOS_ qos = { sizeof(SECURITY_QOS_), 0, 1, 0 };
    BYTE information[0x30];
    ULONG informationLength = sizeof(information);
    PROBE_MESSAGE request, reply;
    HANDLE client = NULL;
    NTSTATUS status;
    int index;
    (void)unused;
    for (index = 0; index < (int)sizeof(information); index++) information[index] = 0;
    status = g_nt.NtConnectPort(&client, &g_name, &qos, NULL, NULL, NULL, information, &informationLength);
    Report("request-client connect", (DWORD)status);
    if (status == 0) {
        for (index = 0; index < (int)sizeof(request); index++) ((BYTE *)&request)[index] = 0;
        request.DataLength = 0x30;
        request.TotalLength = sizeof(request);
        status = g_nt.NtRequestWaitReplyPort(client, &request, &reply);
        Report("request-client request-wait-reply", (DWORD)status);
    }
    SetEvent(g_requestDone);
    return 0;
}

/* The thread pool's work items: does one queued with each flag run? */
static HANDLE g_workRan;
static DWORD WINAPI WorkItem(PVOID context)
{
    Report("work-item-ran flags", (DWORD)(ULONG_PTR)context);
    SetEvent(g_workRan);
    return 0;
}

static void QueueAndWait(const char *where, ULONG flags)
{
    DWORD result;
    BOOL queued = QueueUserWorkItem((PVOID)WorkItem, (PVOID)(ULONG_PTR)flags, flags);
    Out("LPCWAIT: "); Out(where); Out(" queue flags "); OutHex(flags); Out(queued ? " queued" : " refused");
    Out("\r\n");
    if (!queued) { Report("queue-error", GetLastError()); return; }
    result = WaitForSingleObject(g_workRan, 3000);
    Report(result == 0 ? "work-ran" : "work-did-not-run", flags);
}

static VOID WINAPI QueueFromWaitThread(PVOID context, BOOLEAN timedOut)
{
    (void)context; (void)timedOut;
    QueueAndWait("from-wait-thread", 0x80);  /* WT_EXECUTEINPERSISTENTTHREAD */
}

static VOID WINAPI WaitCallback(PVOID context, BOOLEAN timedOut)
{
    (void)context;
    g_waitFired++;
    Report("pool-wait-fired timedOut", timedOut);
    TakeRequest("pool-wait zero-timeout", 0);
}

static DWORD WINAPI ConnectThread(PVOID unused)
{
    SECURITY_QOS_ qos = { sizeof(SECURITY_QOS_), 0, 1, 0 };
    BYTE information[0x30];
    ULONG informationLength = sizeof(information);
    HANDLE client = NULL;
    NTSTATUS status;
    int index;
    (void)unused;
    for (index = 0; index < (int)sizeof(information); index++) information[index] = (BYTE)index;
    status = g_nt.NtConnectPort(&client, &g_name, &qos, NULL, NULL, NULL, information, &informationLength);
    Report("connect returned", (DWORD)status);
    SetEvent(g_connected);
    return 0;
}

static void Connect(void)
{
    DWORD id;
    HANDLE thread = CreateThread(NULL, 0, (PVOID)ConnectThread, NULL, 0, &id);
    if (thread != NULL) CloseHandle(thread);
}

void start(void)
{
    static const WCHAR ntdllName[] = { 'n','t','d','l','l','.','d','l','l', 0 };
    HMODULE ntdll = GetModuleHandleW(ntdllName);
    OBJECT_ATTRIBUTES_ attributes;
    HANDLE wait = NULL;
    NTSTATUS status;
    DWORD result;

    Out("LPCWAIT: START waitable LPC ports\r\n");
    g_nt.NtCreateWaitablePort = (PFN_NtCreateWaitablePort)GetProcAddress(ntdll, "NtCreateWaitablePort");
    g_nt.NtConnectPort = (PFN_NtConnectPort)GetProcAddress(ntdll, "NtConnectPort");
    g_nt.NtReplyWaitReceivePortEx = (PFN_NtReplyWaitReceivePortEx)GetProcAddress(ntdll, "NtReplyWaitReceivePortEx");
    g_nt.NtAcceptConnectPort = (PFN_NtAcceptConnectPort)GetProcAddress(ntdll, "NtAcceptConnectPort");
    g_nt.NtCompleteConnectPort = (PFN_NtCompleteConnectPort)GetProcAddress(ntdll, "NtCompleteConnectPort");
    g_nt.NtRequestWaitReplyPort = (PFN_NtRequestWaitReplyPort)GetProcAddress(ntdll, "NtRequestWaitReplyPort");
    g_nt.NtReplyPort = (PFN_NtReplyPort)GetProcAddress(ntdll, "NtReplyPort");
    g_received = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_connected = CreateEventW(NULL, FALSE, FALSE, NULL);

    g_name.Buffer = g_portName;
    g_name.Length = (USHORT)(sizeof(g_portName) - sizeof(WCHAR));
    g_name.MaximumLength = (USHORT)sizeof(g_portName);
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &g_name;
    attributes.Attributes = 0;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    status = g_nt.NtCreateWaitablePort(&g_port, &attributes, 0x30, 0x48, 0);
    Report("create-waitable-port", (DWORD)status);
    if (status != 0) ExitProcess(1);

    /* 1. A plain wait on the port handle, then a zero-timeout receive. */
    Connect();
    result = WaitForSingleObject(g_port, 3000);
    Report("plain-wait", result);
    result = WaitForSingleObject(g_port, 0);
    Report("plain-wait-again", result);
    TakeRequest("plain zero-timeout", 0);
    if (WaitForSingleObject(g_received, 0) != 0) TakeRequest("plain 2s-timeout", 2000);
    result = WaitForSingleObject(g_connected, 3000);
    Report("client-done", result);

    /* 2. The thread pool's wait (XP's NLA service), then a zero-timeout
       receive in the wait thread. */
    if (!RegisterWaitForSingleObject(&wait, g_port, (PVOID)WaitCallback, NULL, 0xFFFFFFFFu, 4 /* in wait thread */))
        Report("register-wait-failed", GetLastError());
    Connect();
    result = WaitForSingleObject(g_received, 5000);
    Report("pool-received", result);
    if (result != 0) {
        Report("pool-wait-fired-count", g_waitFired);
        result = WaitForSingleObject(g_port, 0);
        Report("port-signalled-after", result);
        TakeRequest("main 2s-timeout", 2000);
    }
    result = WaitForSingleObject(g_connected, 3000);
    Report("client-done", result);
    if (wait != NULL) UnregisterWaitEx(wait, INVALID_HANDLE_VALUE);

    /* 4. A request after the connection, served from the pool's wait. */
    {
        HANDLE serverWait = NULL;
        DWORD id;
        HANDLE thread;
        g_requestDone = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!RegisterWaitForSingleObject(&serverWait, g_port, (PVOID)ServerWaitCallback, NULL, 0xFFFFFFFFu, 4))
            Report("register-server-wait-failed", GetLastError());
        thread = CreateThread(NULL, 0, (PVOID)RequestThread, NULL, 0, &id);
        if (thread != NULL) CloseHandle(thread);
        result = WaitForSingleObject(g_requestDone, 5000);
        Report("request-served", result);
        Report("server-messages", g_serverMessages);
        if (result != 0) {
            /* Not served through the wait: is the request queued anyway? */
            Report("port-signalled-now", WaitForSingleObject(g_port, 0));
            if (serverWait != NULL) UnregisterWaitEx(serverWait, INVALID_HANDLE_VALUE);
            serverWait = NULL;
            ServeOne("main 2s-timeout", 2000);
            Report("request-served-late", WaitForSingleObject(g_requestDone, 3000));
        }
        if (serverWait != NULL) UnregisterWaitEx(serverWait, INVALID_HANDLE_VALUE);
    }

    /* 3. Work items queued with each flag, from this thread and from a
       wait callback (the NLA service queues from its wait callback). */
    g_workRan = CreateEventW(NULL, FALSE, FALSE, NULL);
    QueueAndWait("main", 0x00);              /* WT_EXECUTEDEFAULT */
    QueueAndWait("main", 0x10);              /* WT_EXECUTELONGFUNCTION */
    QueueAndWait("main", 0x80);              /* WT_EXECUTEINPERSISTENTTHREAD */
    {
        HANDLE trigger = CreateEventW(NULL, FALSE, TRUE, NULL), triggerWait = NULL;
        if (RegisterWaitForSingleObject(&triggerWait, trigger, (PVOID)QueueFromWaitThread, NULL, 0xFFFFFFFFu,
                                        4 | 8 /* in wait thread, once */))
            Sleep(4000);
        else
            Report("register-trigger-failed", GetLastError());
    }

    Out("LPCWAIT: DONE\r\n");
    ExitProcess(0);
}
