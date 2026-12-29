/*===========================================================================
  xpcontrolcodestest_network.c -- /network of XPCODES.EXE: the control codes of
                                  the IP driver (\Device\Ip) behind iphlpapi's
                                  CancelIPChangeNotify and GetUniDirectional-
                                  AdapterInfo.

  Notifications of changes of the addresses and routes are asked for in every
  way there is and withdrawn one by one, in another order than they were made:
  exactly the one that is named must end. Then two threads withdraw the same
  one, and notifications are withdrawn while a route and an address of the
  machine come and go: each must end once, one way or the other.
===========================================================================*/
#include "xpcontrolcodestest.h"

__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) PVOID   WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID, BOOL, BOOL, LPCWSTR);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, DWORD, DWORD (WINAPI *)(LPVOID), LPVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE);
__declspec(dllimport) BOOL    WINAPI ResetEvent(HANDLE);
__declspec(dllimport) DWORD   WINAPI GetTickCount(void);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *);
__declspec(dllimport) LONG    WINAPI InterlockedDecrement(LONG volatile *);

#define IP_ROUTE_NOTIFICATION           0x00120034UL
#define IP_SOME_ROUTES_NOTIFICATION     0x0012007CUL
#define IP_ADDRESS_NOTIFICATION         0x00120038UL
#define IP_CANCEL_NOTIFICATION          0x001200A4UL
#define IP_UNIDIRECTIONAL_ADAPTERS      0x00120090UL
#define EXECUTE_ACCESS                  0x20000000UL
#define FILE_IS_OVERLAPPED              0x40000000UL
#define ERROR_INVALID_USER_BUFFER_      1784u
#define ERROR_OPERATION_ABORTED_        995u
#define ERROR_IO_PENDING_               997u
#define IS_PENDING                      0x103u          /* Internal of a request that has not ended */
#define IS_CANCELLED                    0xC0000120UL
#define EVENT_IS_SET                    0u
#define FOREVER                         0xFFFFFFFFUL

typedef struct { ULONG_PTR Internal, InternalHigh; DWORD Offset, OffsetHigh; HANDLE Event; } NOTIFICATION;     /* OVERLAPPED */
typedef DWORD (WINAPI *NOTIFY_CHANGE)(HANDLE *handle, NOTIFICATION *notification);
typedef BOOL  (WINAPI *CANCEL_CHANGE_NOTIFY)(NOTIFICATION *notification);
typedef DWORD (WINAPI *GET_UNIDIRECTIONAL)(PVOID information, DWORD *length);
typedef DWORD (WINAPI *ADD_ADDRESS)(DWORD address, DWORD mask, DWORD interfaceIndex, DWORD *context, DWORD *instance);
typedef DWORD (WINAPI *DELETE_ADDRESS)(DWORD context);
typedef DWORD (WINAPI *GET_ADDRESS_TABLE)(PVOID table, DWORD *length, BOOL sorted);
typedef DWORD (WINAPI *CHANGE_ROUTE)(PVOID route);

static CANCEL_CHANGE_NOTIFY g_cancel;
static NOTIFY_CHANGE        g_notifyAddress, g_notifyRoute;

static void Prepare(NOTIFICATION *notification)
{
    HANDLE event = notification->Event;
    memset(notification, 0, sizeof(*notification));
    notification->Event = event != NULL ? event : CreateEventW(NULL, TRUE, FALSE, NULL);
    ResetEvent(notification->Event);
}

static HANDLE OpenIp(void)
{
    return CreateFileW(L"\\\\.\\Ip", EXECUTE_ACCESS, SHARE_READ_WRITE_, NULL, OPEN_EXISTING_, FILE_IS_OVERLAPPED, NULL);
}

static DWORD AskForNotification(HANDLE handle, DWORD code, NOTIFICATION *notification)
{
    DWORD returned;
    Prepare(notification);
    return DeviceIoControl(handle, code, NULL, 0, NULL, 0, &returned, notification) ? 0 : GetLastError();
}

/* A request to withdraw one; the handle is an overlapped one, but the driver
   answers at once. */
static DWORD Withdraw(HANDLE handle, const void *input, DWORD length)
{
    return Ask(handle, IP_CANCEL_NOTIFICATION, input, length, NULL, 0, NULL);
}

static BOOL HasEndedWith(const NOTIFICATION *notification, DWORD status)
{
    return notification->Internal == status && WaitForSingleObject(notification->Event, 5000) == EVENT_IS_SET;
}

/*---------------------------------------------------------------------------
  The functions.
---------------------------------------------------------------------------*/
/* The function fails, and says why. */
static void CannotWithdraw(const char *check, NOTIFICATION *notification)
{
    BOOL worked;
    DWORD error;
    SetLastError(0);
    worked = g_cancel(notification);
    error = GetLastError();
    if (Check(!worked, check, error)) Same(check, error, ERROR_INVALID_PARAMETER_);
}

static void TestFunctions(void)
{
    static NOTIFICATION address, route;
    HANDLE handle = NULL, routeHandle = NULL;
    DWORD length = 0, answer[4];
    GET_UNIDIRECTIONAL getUnidirectional =
        (GET_UNIDIRECTIONAL)GetProcAddress(LoadLibraryW(L"iphlpapi.dll"), "GetUniDirectionalAdapterInfo");

    Prepare(&address);
    Prepare(&route);
    Same("notify-address", g_notifyAddress(&handle, &address), ERROR_IO_PENDING_);
    Same("notify-route", g_notifyRoute(&routeHandle, &route), ERROR_IO_PENDING_);
    Check(handle == routeHandle && handle != NULL, "one-handle", 0);
    Check(g_cancel(&address), "cancel-address", GetLastError());
    Check(HasEndedWith(&address, IS_CANCELLED), "address-is-over", (DWORD)address.Internal);
    Check(route.Internal == IS_PENDING, "route-is-not", (DWORD)route.Internal);
    CannotWithdraw("cancel-again", &address);
    Check(g_cancel(&route), "cancel-route", GetLastError());
    Check(HasEndedWith(&route, IS_CANCELLED), "route-is-over", (DWORD)route.Internal);
    CannotWithdraw("cancel-nothing", NULL);

    if (getUnidirectional == NULL) return;
    Info("unidirectional-function", getUnidirectional(answer, &length));    /* Windows 2000's own: not supported */
}

/*---------------------------------------------------------------------------
  The codes.
---------------------------------------------------------------------------*/
static void TestCodes(void)
{
    static const DWORD kinds[] = { IP_ROUTE_NOTIFICATION, IP_SOME_ROUTES_NOTIFICATION, IP_ADDRESS_NOTIFICATION };
    enum { KINDS = sizeof(kinds) / sizeof(kinds[0]), MANY = 63 };
    static NOTIFICATION notifications[MANY];
    HANDLE handle = OpenIp(), other = OpenIp();
    DWORD index, wrong = 0, room[4], returned, length;
    PVOID named;

    if (!Check(handle != INVALID_HANDLE_VALUE_ && other != INVALID_HANDLE_VALUE_, "ip-driver", GetLastError())) return;
    /* the lengths; the notification of another file */
    named = &notifications[0];
    Same("ask", AskForNotification(handle, IP_ADDRESS_NOTIFICATION, &notifications[0]), ERROR_IO_PENDING_);
    Same("cancel-no-input", Withdraw(handle, NULL, 0), ERROR_INVALID_USER_BUFFER_);
    Same("cancel-short-input", Withdraw(handle, &named, 3), ERROR_INVALID_USER_BUFFER_);
    memset(room, 0, sizeof(room));
    memcpy(room, &named, sizeof(named));
    Same("cancel-long-input", Withdraw(handle, room, 8), ERROR_INVALID_USER_BUFFER_);
    Same("cancel-from-another-file", Withdraw(other, &named, sizeof(named)), ERROR_INVALID_PARAMETER_);
    Check(notifications[0].Internal == IS_PENDING, "still-there", (DWORD)notifications[0].Internal);
    Same("cancel", Withdraw(handle, &named, sizeof(named)), 0);
    Check(HasEndedWith(&notifications[0], IS_CANCELLED), "is-over", (DWORD)notifications[0].Internal);

    /* many, of all kinds, withdrawn in another order */
    for (index = 0; index < MANY; index++)
        if (AskForNotification(handle, kinds[index % KINDS], &notifications[index]) != ERROR_IO_PENDING_) wrong++;
    Same("ask-for-many", wrong, 0);
    for (index = 0; index < MANY; index++) {
        DWORD which = index * 26 % MANY, others, pending = 0;       /* 26 and 63 have no common factor */
        named = &notifications[which];
        if (Withdraw(handle, &named, sizeof(named)) != 0 || !HasEndedWith(&notifications[which], IS_CANCELLED)) wrong++;
        for (others = 0; others < MANY; others++) if (notifications[others].Internal == IS_PENDING) pending++;
        if (pending != MANY - 1 - index) wrong++;
    }
    Same("withdrawn-one-by-one", wrong, 0);

    /* a file that is closed takes its notifications along */
    Same("ask-other", AskForNotification(other, IP_ROUTE_NOTIFICATION, &notifications[0]), ERROR_IO_PENDING_);
    CloseHandle(other);
    named = &notifications[0];
    Info("closed-file", (DWORD)notifications[0].Internal);

    for (length = 0; length <= 16; length += 4) {
        memset(room, 0xCC, sizeof(room));
        Same("receive-only-adapters", Ask(handle, IP_UNIDIRECTIONAL_ADAPTERS, NULL, 0, room, length, &returned),
             length < 8 ? ERROR_MORE_DATA_ : 0);
        Same("receive-only-adapters-length", returned, length < 8 ? 0 : 8);
        if (length >= 8) Check(room[0] == 0 && room[1] == 0, "receive-only-adapters-none", room[0]);
    }
    CloseHandle(handle);
}

/*---------------------------------------------------------------------------
  Several at once.
---------------------------------------------------------------------------*/
static NOTIFICATION   g_shared;
static HANDLE         g_go[2], g_done[2];
static LONG volatile  g_withdrawals;
static BOOL volatile  g_stop;

static DWORD WINAPI WithdrawShared(LPVOID context)
{
    DWORD index = (DWORD)(ULONG_PTR)context;
    for (;;) {
        WaitForSingleObject(g_go[index], FOREVER);
        ResetEvent(g_go[index]);
        if (g_stop) return 0;
        if (g_cancel(&g_shared)) InterlockedIncrement(&g_withdrawals);
        SetEvent(g_done[index]);
    }
}

static void TestTwoThreads(void)
{
    enum { ROUNDS = 2000 };
    HANDLE threads[2], handle;
    DWORD index, round, wrong = 0;
    for (index = 0; index < 2; index++) {
        g_go[index] = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_done[index] = CreateEventW(NULL, FALSE, FALSE, NULL);
        threads[index] = CreateThread(NULL, 0, WithdrawShared, (LPVOID)(ULONG_PTR)index, 0, NULL);
    }
    for (round = 0; round < ROUNDS; round++) {
        Prepare(&g_shared);
        g_withdrawals = 0;
        if ((round & 1 ? g_notifyAddress : g_notifyRoute)(&handle, &g_shared) != ERROR_IO_PENDING_) wrong++;
        SetEvent(g_go[0]);
        SetEvent(g_go[1]);
        WaitForSingleObject(g_done[0], FOREVER);
        WaitForSingleObject(g_done[1], FOREVER);
        if (g_withdrawals != 1 || !HasEndedWith(&g_shared, IS_CANCELLED)) wrong++;
    }
    g_stop = TRUE;
    for (index = 0; index < 2; index++) {
        SetEvent(g_go[index]);
        WaitForSingleObject(threads[index], FOREVER);
        CloseHandle(threads[index]);
    }
    Same("two-threads-one-notification", wrong, 0);
}

/* A route to TEST-NET comes and goes at the first adapter, and a few times an
   address of it does. Not more: Windows 2000 gives the adapter's driver a wake-up
   pattern for each address and does not take it back, and its driver for the
   RTL8139 (1999) numbers them without end -- the fifteenth and all later ones it
   writes behind its card's own registers, into whatever device has those ports
   (on a virtual machine of QEMU the USB controller, whose devices then go). */
#define ADDRESSES_AT_MOST               4
typedef struct { DWORD Destination, Mask, Policy, NextHop, InterfaceIndex, Type, Protocol, Age, NextHopSystem, Metric[5]; } ROUTE;
#define ROUTE_IS_DIRECT                 3u
#define ROUTE_MADE_BY_A_PROGRAM         3u
#define NO_METRIC                       0xFFFFFFFFUL
static LONG volatile  g_addressChanges, g_routeChanges;
static ROUTE          g_route = { 0x000200C0UL, 0x00FFFFFFUL, 0, 0, 0, ROUTE_IS_DIRECT, ROUTE_MADE_BY_A_PROGRAM, 0, 0,      /* 192.0.2.0 */
                                  { 1, NO_METRIC, NO_METRIC, NO_METRIC, NO_METRIC } };
static BOOL volatile  g_changesEnd;
static DWORD WINAPI ChangeRoutesAndAddresses(LPVOID context)
{
    HMODULE iphlpapi = LoadLibraryW(L"iphlpapi.dll");
    ADD_ADDRESS addAddress = (ADD_ADDRESS)GetProcAddress(iphlpapi, "AddIPAddress");
    DELETE_ADDRESS deleteAddress = (DELETE_ADDRESS)GetProcAddress(iphlpapi, "DeleteIPAddress");
    CHANGE_ROUTE createRoute = (CHANGE_ROUTE)GetProcAddress(iphlpapi, "CreateIpForwardEntry");
    CHANGE_ROUTE deleteRoute = (CHANGE_ROUTE)GetProcAddress(iphlpapi, "DeleteIpForwardEntry");
    DWORD round, addresses = 0;
    (void)context;
    for (round = 0; !g_changesEnd; round++) {
        DWORD entry = 0, instance = 0;
        if (createRoute(&g_route) == 0) InterlockedIncrement(&g_routeChanges); else Sleep(50);
        if (deleteRoute(&g_route) == 0) InterlockedIncrement(&g_routeChanges);
        if (round % 64 == 8 && addresses < ADDRESSES_AT_MOST) {
            addresses++;
            if (addAddress(0x070200C0UL, 0x00FFFFFFUL, g_route.InterfaceIndex, &entry, &instance) != 0) continue;              /* 192.0.2.7 */
            InterlockedIncrement(&g_addressChanges);
            deleteAddress(entry);
            InterlockedIncrement(&g_addressChanges);
        }
    }
    return 0;
}

static void TestWhileTheNetworkChanges(void)
{
    static struct { DWORD Count; struct { DWORD Address, Index, Mask, Broadcast, Reassembly; WORD Unused, Type; } Row[32]; } table;
    GET_ADDRESS_TABLE getAddressTable = (GET_ADDRESS_TABLE)GetProcAddress(LoadLibraryW(L"iphlpapi.dll"), "GetIpAddrTable");
    static NOTIFICATION notification;
    HANDLE thread, handle;
    DWORD length = sizeof(table), index, wrong = 0, byChange = 0, withdrawn = 0, rounds = 0, end;

    if (!Check(getAddressTable(&table, &length, TRUE) == 0, "address-table", 0)) return;
    for (index = 0; index < table.Count && (table.Row[index].Address & 0xFF) == 127; index++) ;
    if (index == table.Count) { Info("no-adapter", 0); return; }
    g_route.InterfaceIndex = table.Row[index].Index;
    g_route.NextHop = table.Row[index].Address;
    thread = CreateThread(NULL, 0, ChangeRoutesAndAddresses, NULL, 0, NULL);
    for (end = GetTickCount() + 8000; (LONG)(end - GetTickCount()) > 0; rounds++) {
        BOOL isWithdrawn;
        Prepare(&notification);
        if ((rounds & 1 ? g_notifyAddress : g_notifyRoute)(&handle, &notification) != ERROR_IO_PENDING_) { wrong++; break; }
        if (rounds % 8 == 0) Sleep(rounds % 24);
        isWithdrawn = g_cancel(&notification);
        /* withdrawn, or ended by a change just before */
        if (WaitForSingleObject(notification.Event, 10000) != EVENT_IS_SET) { wrong++; break; }
        if (notification.Internal == IS_CANCELLED) withdrawn++;
        else if (notification.Internal == 0) byChange++;
        else wrong++;
        if (!isWithdrawn && notification.Internal == IS_CANCELLED) wrong++;
    }
    g_changesEnd = TRUE;
    WaitForSingleObject(thread, FOREVER);
    CloseHandle(thread);
    Same("while-routes-and-addresses-change", wrong, 0);
    Check(g_routeChanges > 100, "route-changes", (DWORD)g_routeChanges);
    Check(g_addressChanges >= 2, "address-changes", (DWORD)g_addressChanges);       /* how many depends on the machine's speed */
    Info("ended-by-a-change", byChange);
    Info("withdrawn", withdrawn);
}

void TestNetwork(void)
{
    HMODULE iphlpapi = LoadLibraryW(L"iphlpapi.dll");
    static NOTIFICATION left[4];
    HANDLE handle;
    DWORD index;
    g_cancel = (CANCEL_CHANGE_NOTIFY)GetProcAddress(iphlpapi, "CancelIPChangeNotify");
    g_notifyAddress = (NOTIFY_CHANGE)GetProcAddress(iphlpapi, "NotifyAddrChange");
    g_notifyRoute = (NOTIFY_CHANGE)GetProcAddress(iphlpapi, "NotifyRouteChange");
    if (!Check(g_cancel != NULL && g_notifyAddress != NULL && g_notifyRoute != NULL, "network-functions", GetLastError())) return;
    g_prefix = "network ";
    TestFunctions();
    TestCodes();
    TestTwoThreads();
    TestWhileTheNetworkChanges();
    /* the end of the program withdraws what it leaves */
    for (index = 0; index < 4; index++) {
        Prepare(&left[index]);
        (index & 1 ? g_notifyAddress : g_notifyRoute)(&handle, &left[index]);
    }
    g_prefix = "";
}
