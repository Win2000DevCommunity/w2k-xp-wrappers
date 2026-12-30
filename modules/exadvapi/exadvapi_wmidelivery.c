/*===========================================================================
  exadvapi_wmidelivery.c -- the WMI service tells its listeners what happens,
                            and nobody else has to wait for them.

  THE HANG
  --------
  Found with Office 2010: after a repair and a restart the desktop stayed empty,
  for ever, with the processor idle.

  A DLL that writes event traces registers itself as a provider when it is loaded
  and takes that back when the program ends (RegisterTraceGuids,
  UnregisterTraceGuids); Office's MSO.DLL and GROOVEEX.DLL do, the .NET Framework
  does. On Windows 2000 both are calls to the service "Wmi", wmicore.dll in
  services.exe. For each of them the service tells every process that listens --
  whoever has used WmiOpenBlock or WmiNotificationRegistration, the WMI service
  winmgmt.exe before all others -- with an asynchronous remote procedure call to
  that process (its pipe is \pipe\WMIEP_<process id>). It makes that call on the
  thread of whoever has registered. Asynchronous is only the answer: the
  connection is made first, by that thread, while it holds the lock of the binding
  to the listener, and without a limit of time.

  So a listener that does not answer stops everybody. Here it was a second
  winmgmt.exe at its end: the loader called MSO.DLL's DllMain, which took its
  registration back; the service wanted to tell the very same process of it, which
  had no thread left to answer. Explorer, which loads GROOVEEX.DLL before it makes
  the desktop, waited behind them, and with it every other program that registered.

    routine, wmicore.dll 5.0.2195.6611
    WmipDeliverNotification            767546D0   one event for one listener
    WmipClient_NotificationDelivery    767547BD   the call: NdrAsyncClientCall
    WmipNotificationDeliveryApcRoutine 767547EE   the call has ended
    WmipDCCleanup                      767538A0   the listener is gone: RpcBindingFree

  WHAT WINDOWS XP DOES
  --------------------
  There the kernel has the registrations. An event is put into a queue of the
  listener's, and the listener fetches it when it can (WmipProcessEvent, ntoskrnl
  5.1.2600.5512). Whoever registers never waits for a listener.

  WHAT IS DONE HERE
  -----------------
  The same, with the service's own calls. Each listener has a queue and a thread
  that makes the calls to it, one after the other, in the order of the events. The
  service's thread only puts a copy of the event into the queue. If a listener does
  not answer, only its own thread waits -- until it answers again or its process has
  ended, when the call fails, as it always did.

  How long a queue can become, the service itself decides: it counts the events on
  their way to a listener, does not send more than 128 at a time, and tells the
  listener later how many it has missed (WmipCalcLostEvents). It counts them down
  when a call has ended (CALL.ended), and gives the reference back that has kept
  the listener's record and binding. Windows 2000 has that done on another thread,
  one of services.exe's thread pool, possibly before the first one has returned from
  the call it is about. Here it is done on the listener's thread, which is told of a
  call's end only while it waits for something to do: never too early, and it does
  not matter what else the pool is busy with.

  A listener's thread ends when the service frees the binding. Then no call to it
  can be on its way any more, as each holds a reference to the listener's record.

  HOW IT GETS THERE
  -----------------
  No file and no code is changed. When services.exe registers the interface of the
  WMI service with the RPC runtime, before anybody can call it, two of wmicore.dll's
  imports are pointed at the routines below (exadvapi_servicestart.c calls
  ExaTakeWmiDeliveries). The security is the service's own: it makes its calls with a
  restricted token on the thread, and each listener's thread uses that same token.
===========================================================================*/
#include "exadvapi_controller.h"

typedef DWORD (WINAPI *THREAD_ROUTINE)(PVOID parameter);
typedef struct { ULONG_PTR parts[6]; } CRITICAL_SECTION_;             /* RTL_CRITICAL_SECTION, 24 bytes, Windows' own */

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) HANDLE  WINAPI GetCurrentThread(void);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID security, SIZE_T stack, THREAD_ROUTINE routine, PVOID parameter,
                                                  DWORD flags, DWORD *threadId);
__declspec(dllimport) HANDLE  WINAPI CreateEventW(PVOID security, BOOL manualReset, BOOL initialState, LPCWSTR name);
__declspec(dllimport) BOOL    WINAPI SetEvent(HANDLE event);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE object);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObjectEx(HANDLE object, DWORD milliseconds, BOOL alertable);
__declspec(dllimport) PVOID   WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID memory);
__declspec(dllimport) VOID    WINAPI InitializeCriticalSection(CRITICAL_SECTION_ *section);
__declspec(dllimport) VOID    WINAPI EnterCriticalSection(CRITICAL_SECTION_ *section);
__declspec(dllimport) VOID    WINAPI LeaveCriticalSection(CRITICAL_SECTION_ *section);
__declspec(dllimport) BOOL    WINAPI OpenThreadToken(HANDLE thread, DWORD access, BOOL openAsSelf, HANDLE *token);
__declspec(dllimport) BOOL    WINAPI SetThreadToken(HANDLE *thread, HANDLE token);

#define INFINITE_                       0xFFFFFFFFUL
#define LMEM_ZEROINIT_                  0x0040           /* and fixed */
#define TOKEN_IMPERSONATE_              0x0004UL
#define TOKEN_QUERY_                    0x0008UL

/*===========================================================================
  Section 1 -- a delivery, as the service makes it.
===========================================================================*/
/* RPC_ASYNC_STATE, rpcasync.h: one asynchronous call, from RpcAsyncInitializeHandle until the
   service frees it. */
#define CALL_SIGNATURE                  0x43595341UL     /* "ASYC" */
#define ENDED_BY_APC                    2                /* RpcNotificationTypeApc */
typedef struct CALL_ CALL;
typedef VOID (WINAPI *CALL_ENDED_ROUTINE)(CALL *call, PVOID context, DWORD event);
struct CALL_ {
    DWORD              size;                             /* 00   of this record */
    DWORD              signature;                        /* 04   CALL_SIGNATURE */
    LONG               lock;                             /* 08 */
    DWORD              flags;                            /* 0C */
    PVOID              stubInformation;                  /* 10   NULL: no call is on its way */
    PVOID              listenerRecord;                   /* 14   the service's, with a reference for this call */
    PVOID              runtimeInformation;               /* 18 */
    DWORD              event;                            /* 1C */
    DWORD              notificationType;                 /* 20   ENDED_BY_APC */
    CALL_ENDED_ROUTINE ended;                            /* 24   WmipNotificationDeliveryApcRoutine: counts the event down, frees */
    HANDLE             notifiedThread;                   /* 28   ... this record, gives the reference back; an APC of this thread's */
    DWORD              rest[6];                          /* 2C */
};

/* What the stub of the call gets, as it lies on the stack (WmipClient_NotificationDelivery). */
typedef struct {
    CALL       *call;
    PVOID       binding;                                 /* to the listener's process */
    DWORD       eventBytes;
    const VOID *event;                                   /* WNODE_HEADER, several of them if need be */
    DWORD       fifth, sixth;                            /* 0 and 0x100000; no listener looks at them */
    LONG        result;                                  /* the stub's description counts it, too */
} DELIVERY_ARGUMENTS;

/* NdrAsyncClientCall (rpcrt4.dll): on i386 the third argument is the address of the stub's. */
typedef PVOID (__cdecl *ASYNCHRONOUS_CLIENT_CALL)(const VOID *stubDescription, const VOID *procedureDescription,
                                                  DELIVERY_ARGUMENTS *arguments);
typedef LONG (WINAPI *BINDING_FREE)(PVOID *binding);

static ASYNCHRONOUS_CLIENT_CALL g_asynchronousClientCall;            /* the RPC runtime's */
static BINDING_FREE             g_bindingFree;

static BOOL IsDelivery(const DELIVERY_ARGUMENTS *arguments)
{
    const CALL *call = arguments->call;
    return call != NULL && call->signature == CALL_SIGNATURE && call->size == sizeof(*call) &&
           call->notificationType == ENDED_BY_APC && call->ended != NULL && call->listenerRecord != NULL &&
           arguments->binding != NULL && arguments->event != NULL;
}

/*===========================================================================
  Section 2 -- the listeners and what is on its way to them.
===========================================================================*/
typedef struct DELIVERY_ {
    struct DELIVERY_  *next;
    const VOID        *stubDescription, *procedureDescription;       /* the service's constants */
    DELIVERY_ARGUMENTS arguments;                        /* .event is the copy behind this record */
} DELIVERY;

typedef struct LISTENER_ {
    struct LISTENER_ *next;
    PVOID             binding;                           /* by which the service knows it */
    BOOL              isGone;                            /* the service has freed the binding, whose value may come again */
    DELIVERY         *first, *last;                      /* the queue */
    HANDLE            thread;                            /* makes the calls, and is told when one has ended */
    HANDLE            somethingToDo;                     /* event: the queue has got something, or isGone */
    HANDLE            token;                             /* what the service has on its thread while it makes a call */
} LISTENER;

/* The list, and in each listener isGone and the queue. Nothing is called with it held that could
   wait for anything. */
static CRITICAL_SECTION_ g_listenersLock;
static LISTENER         *g_listeners;

/* With the lock held. */
static LISTENER *FindListener(PVOID binding)
{
    LISTENER *listener;
    for (listener = g_listeners; listener != NULL; listener = listener->next)
        if (listener->binding == binding && !listener->isGone) return listener;
    return NULL;
}

static VOID FreeListener(LISTENER *listener)
{
    if (listener->thread != NULL) CloseHandle(listener->thread);
    if (listener->somethingToDo != NULL) CloseHandle(listener->somethingToDo);
    if (listener->token != NULL) CloseHandle(listener->token);
    LocalFree(listener);
}

/*---------------------------------------------------------------------------
  The listener's thread.
---------------------------------------------------------------------------*/
/* The runtime reports a call that cannot be made with an exception. */
static VOID __cdecl MakeCall(PVOID parameter)
{
    DELIVERY *delivery = (DELIVERY *)parameter;
    g_asynchronousClientCall(delivery->stubDescription, delivery->procedureDescription, &delivery->arguments);
}

static VOID Deliver(const LISTENER *listener, DELIVERY *delivery)
{
    CALL *call = delivery->arguments.call;
    BOOL isMade;
    call->notifiedThread = listener->thread;
    isMade = SetThreadToken(NULL, listener->token) && ExCoreGuardedCall(MakeCall, delivery) == 0;
    SetThreadToken(NULL, NULL);
    if (!isMade) call->ended(call, NULL, 0);             /* nobody else will tell the service */
}

static DWORD WINAPI ListenerThread(PVOID parameter)
{
    LISTENER *listener = (LISTENER *)parameter, **link;
    for (;;) {
        DELIVERY *delivery;
        BOOL isGone;
        EnterCriticalSection(&g_listenersLock);
        delivery = listener->first;
        if (delivery != NULL) {
            listener->first = delivery->next;
            if (listener->first == NULL) listener->last = NULL;
        }
        isGone = listener->isGone;
        LeaveCriticalSection(&g_listenersLock);
        if (delivery != NULL) {
            Deliver(listener, delivery);
            LocalFree(delivery);                         /* the runtime has the event in a buffer of its own */
        } else if (isGone) {
            break;
        } else {
            WaitForSingleObjectEx(listener->somethingToDo, INFINITE_, TRUE);         /* calls that have ended are reported here */
        }
    }
    EnterCriticalSection(&g_listenersLock);
    for (link = &g_listeners; *link != listener; link = &(*link)->next) { }
    *link = listener->next;
    LeaveCriticalSection(&g_listenersLock);
    FreeListener(listener);
    return 0;
}

/* With the lock held, on the service's thread, which has the token for the call. The new thread waits for the
   lock first, and then finds listener->thread and the queue as they should be. */
static LISTENER *AddListener(PVOID binding)
{
    LISTENER *listener = (LISTENER *)LocalAlloc(LMEM_ZEROINIT_, sizeof(*listener));
    DWORD threadId;
    if (listener == NULL) return NULL;
    listener->binding = binding;
    listener->somethingToDo = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (listener->somethingToDo != NULL &&
        OpenThreadToken(GetCurrentThread(), TOKEN_QUERY_ | TOKEN_IMPERSONATE_, TRUE, &listener->token))
        listener->thread = CreateThread(NULL, 0, ListenerThread, listener, 0, &threadId);
    if (listener->thread == NULL) {
        FreeListener(listener);
        return NULL;
    }
    listener->next = g_listeners;
    g_listeners = listener;
    return listener;
}

/*===========================================================================
  Section 3 -- what the service calls.
===========================================================================*/
/* wmicore.dll's NdrAsyncClientCall. When something is missing here -- memory, a thread --, the
   call is made at once, as Windows 2000 does it. */
static PVOID __cdecl PutIntoQueue(const VOID *stubDescription, const VOID *procedureDescription, DELIVERY_ARGUMENTS *arguments)
{
    LISTENER *listener = NULL;
    DELIVERY *delivery = NULL;
    if (IsDelivery(arguments) && arguments->eventBytes < (DWORD)-1 - sizeof(*delivery))
        delivery = (DELIVERY *)LocalAlloc(LMEM_ZEROINIT_, sizeof(*delivery) + arguments->eventBytes);
    if (delivery != NULL) {
        const BYTE *event = (const BYTE *)arguments->event;
        BYTE *copy = (BYTE *)(delivery + 1);
        DWORD index;
        for (index = 0; index < arguments->eventBytes; index++) copy[index] = event[index];
        delivery->stubDescription = stubDescription;
        delivery->procedureDescription = procedureDescription;
        delivery->arguments = *arguments;
        delivery->arguments.event = copy;

        EnterCriticalSection(&g_listenersLock);
        listener = FindListener(arguments->binding);
        if (listener == NULL) listener = AddListener(arguments->binding);
        if (listener != NULL) {
            if (listener->last != NULL) listener->last->next = delivery;
            else listener->first = delivery;
            listener->last = delivery;
            SetEvent(listener->somethingToDo);           /* with the lock held: the listener is not freed meanwhile */
        }
        LeaveCriticalSection(&g_listenersLock);
        if (listener != NULL) return NULL;               /* the service does not look at the result */
        LocalFree(delivery);
    }
    return g_asynchronousClientCall(stubDescription, procedureDescription, arguments);
}

/* wmicore.dll's RpcBindingFree: for the listeners, and for the providers it calls when a session
   enables them. */
static LONG WINAPI FreeBinding(PVOID *binding)
{
    if (binding != NULL && *binding != NULL) {
        LISTENER *listener;
        EnterCriticalSection(&g_listenersLock);
        listener = FindListener(*binding);
        if (listener != NULL) {
            listener->isGone = TRUE;                     /* before the value can be another binding's */
            SetEvent(listener->somethingToDo);
        }
        LeaveCriticalSection(&g_listenersLock);
    }
    return g_bindingFree(binding);
}

/* Points one of the service's imports at `replacement`. The original is known before anybody can get there. */
static BOOL TakeImport(HMODULE service, LPCSTR functionName, PVOID replacement, PVOID *original)
{
    PVOID *slot = ExCoreFindImportSlot(service, "rpcrt4.dll", functionName);
    if (slot == NULL || *slot == NULL) return FALSE;
    *original = *slot;
    return ExCoreRedirectImport(service, "rpcrt4.dll", functionName, replacement, NULL);
}

/* services.exe registers another interface with the RPC runtime. It does that on one thread, its
   services start one after the other. */
void ExaTakeWmiDeliveries(void)
{
    static BOOL areTaken;
    HMODULE service;
    if (areTaken || (service = GetModuleHandleW(L"wmicore.dll")) == NULL) return;
    areTaken = TRUE;
    InitializeCriticalSection(&g_listenersLock);
    /* First the end of a listener is seen, then there are listeners. */
    if (TakeImport(service, "RpcBindingFree", (PVOID)FreeBinding, (PVOID *)&g_bindingFree))
        TakeImport(service, "NdrAsyncClientCall", (PVOID)PutIntoQueue, (PVOID *)&g_asynchronousClientCall);
}
