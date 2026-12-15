/*===========================================================================
  exwsock_nsquery.c -- Windows XP's WSANSPIoctl, and the lookup that stays on
                       its name space provider after a change notification,
                       over Windows 2000's ws2_32 lookup objects.

  WHAT WINDOWS XP DOES
  --------------------
  Windows XP's ws2_32 (5.1.2600.5512, reverse-engineered with its symbols):
    * WSANSPIoctl(lookup, code, ..., completion): Winsock must be started;
      the completion, when given, must be readable (16 bytes) and the
      returned-bytes pointer writable (WSAEINVAL otherwise); the lookup must
      be a lookup (WSA_INVALID_HANDLE); a lookup being ended answers
      WSAECANCELLED. NSQUERY::Ioctl then counts the lookup's name space
      providers that implement NSPIoctl: none -- WSAEOPNOTSUPP; two or more
      -- WSAEINVAL (it would not know which one is meant); one -- its
      NSPIoctl answers, given the calling thread's WSATHREADID. When that was
      SIO_NSP_NOTIFY_CHANGE and it succeeded or is pending, the lookup
      object records that a change notification was asked for.
    * NSQUERY::LookupServiceNext: once every provider of a lookup reported
      WSA_E_NO_MORE (or failed) the lookup has no current provider. If a
      change notification was asked for, every later WSALookupServiceNext
      takes the last provider that implements NSPIoctl back, puts it at the
      end of the lookup's provider list and asks it again -- that is how a
      program learns what changed after its notification fired (Network
      Location Awareness: RESULT_IS_ADDED / _CHANGED / _DELETED).

  WINDOWS 2000
  ------------
  Windows 2000's ws2_32 has neither. Its lookup object (NSQUERY, 0x40 bytes)
  and its name space provider objects are reverse-engineered from ws2_32
  5.0.2195.6601 below. Its NSPROVIDER keeps a routine table of 0x2C bytes,
  without NSPIoctl; the one name space provider on Windows 2000 that
  implements NSPIoctl is ExWsock's own NS_NLA provider (exwsock_nla.c),
  recognised by its NSPLookupServiceNext routine. WSANSPIoctl here is XP's,
  provider counting included, calling that provider's NSPIoctl directly.

  XP's second step cannot be put where XP has it. WSAStartup -- Windows
  2000's as XP's (CheckForHookersOrChainers) -- asks GetProcAddress for 106
  of ws2_32's own exports, WSALookupServiceNextW and WSALookupServiceNextA
  among them, and fails with WSASYSNOTREADY when one is not the function
  ws2_32 compiled in: an augmented ws2_32 that repointed them at ExWsock
  left every program without Winsock (acceptance run #59). So the step is
  taken on Windows 2000's lookup object, at the two moments ExWsock code
  runs, with the same effect:
    * when WSANSPIoctl's notification request succeeds or is pending, the
      NLA provider's lookup is marked (Windows 2000's lookup object has no
      room for XP's mark; the provider's lookup lives exactly as long) and,
      if the lookup has no current provider any more, the provider is put
      at the end of the list and made current -- XP's step, taken when the
      program asks instead of at its next WSALookupServiceNext, the first
      call that could tell the difference;
    * when the marked provider's NSPLookupServiceNext fails, it is the
      lookup's last provider and Windows 2000's WSALookupServiceNext is about
      to leave the lookup without a current provider: the provider then
      makes current a second provider state for the same provider lookup,
      kept in its lookup and never on the list (its successor is the list's
      end), so the call still ends with the provider's answer while the
      lookup keeps a current provider for the next call -- in effect XP's
      step for that next call. Called through that state, it makes the
      lookup's own state current again; the two alternate.
  Windows 2000 reads a lookup's current provider only in
  WSALookupServiceNext; WSALookupServiceEnd and the lookup's deletion walk
  the list alone, and the provider's lookup puts the lookup's own state back
  before it ends (ExWsockNsQueryRelease).

  One case differs from XP: a lookup over several name spaces (NS_ALL) in
  which the NLA provider is not the last provider, asked for a notification
  before the providers after it reported everything -- Windows 2000 then
  leaves the lookup when the last of them is done, where XP goes back to the
  NLA provider at the next call. Programs ask NS_NLA for its notifications.

  A handle that is not a Windows 2000 lookup object, or one being ended, is
  left to Windows 2000's own code, which answers as before.
===========================================================================*/
#include "excore.h"
#include "exwsock_nsquery.h"

/*---------------------------------------------------------------------------
  Windows 2000's ws2_32 objects (ws2_32 5.0.2195.6601).
---------------------------------------------------------------------------*/
typedef struct _W2K_LIST_ENTRY {
    struct _W2K_LIST_ENTRY *Flink;
    struct _W2K_LIST_ENTRY *Blink;
} W2K_LIST_ENTRY;

typedef struct _W2K_CRITICAL_SECTION { DWORD opaque[6]; } W2K_CRITICAL_SECTION;

/* NSPROVIDER: one loaded name space provider. */
typedef struct _W2K_NSPROVIDER {
    LONG    ReferenceCount;          /* 0x00 */
    DWORD   Reserved;                /* 0x04 */
    HMODULE Library;                 /* 0x08 */
    DWORD   RoutinesSize;            /* 0x0C NSP_ROUTINE (0x2C bytes) */
    DWORD   MajorVersion;            /* 0x10 */
    DWORD   MinorVersion;            /* 0x14 */
    PVOID   NSPCleanup;              /* 0x18 */
    PVOID   NSPLookupServiceBegin;   /* 0x1C */
    PVOID   NSPLookupServiceNext;    /* 0x20 */
    PVOID   NSPLookupServiceEnd;     /* 0x24 */
    PVOID   NSPSetService;           /* 0x28 */
    PVOID   NSPInstallServiceClass;  /* 0x2C */
    PVOID   NSPRemoveServiceClass;   /* 0x30 */
    PVOID   NSPGetServiceClassInfo;  /* 0x34 */
    BYTE    ProviderId[16];          /* 0x38 */
} W2K_NSPROVIDER;

/* NSPROVIDERSTATE: one provider of one lookup. WSALookupServiceNext calls
   Provider->NSPLookupServiceNext(ProviderLookup, ...) for the current one;
   its successor is the next entry of the lookup's list (none at the end). */
typedef struct _W2K_NSPROVIDERSTATE {
    W2K_LIST_ENTRY  Links;           /* 0x00 in W2K_NSQUERY.Providers */
    W2K_NSPROVIDER *Provider;        /* 0x08 */
    HANDLE          ProviderLookup;  /* 0x0C what the provider's Begin returned */
} W2K_NSPROVIDERSTATE;

/* NSQUERY: a lookup (the handle WSALookupServiceBegin returns). */
#define W2K_NSQUERY_SIGNATURE 0xBEADFACEu
typedef struct _W2K_NSQUERY {
    W2K_CRITICAL_SECTION Lock;              /* 0x00                                      */
    BOOL                 ShuttingDown;      /* 0x18 set by WSALookupServiceEnd            */
    LONG                 CallsInProgress;   /* 0x1C counted around provider calls; End
                                               leaves deleting the lookup to the last    */
    W2K_LIST_ENTRY       Providers;         /* 0x20                                      */
    W2K_NSPROVIDERSTATE *CurrentProvider;   /* 0x28 NULL: every provider said no more     */
    PVOID                SavedQuery;        /* 0x2C for a second try after an autodial    */
    DWORD                ControlFlags;      /* 0x30                                      */
    PVOID                Catalog;           /* 0x34                                      */
    BOOL                 TryAutodial;       /* 0x38                                      */
    DWORD                Signature;         /* 0x3C W2K_NSQUERY_SIGNATURE                 */
} W2K_NSQUERY;

_Static_assert(sizeof(W2K_NSPROVIDER) == 0x48, "Windows 2000 NSPROVIDER prefix is 0x48 bytes");
_Static_assert(sizeof(W2K_NSPROVIDERSTATE) == 0x10, "Windows 2000 NSPROVIDERSTATE is 0x10 bytes");
_Static_assert(sizeof(W2K_NSQUERY) == 0x40, "Windows 2000 NSQUERY is 0x40 bytes");
_Static_assert(sizeof(((EXWS_NSQUERY_BINDING *)0)->ResumeState) >= sizeof(W2K_NSPROVIDERSTATE),
               "the binding holds a whole provider state");

#define EXWS_SOCKET_ERROR             (-1)
#define EXWS_WSA_INVALID_HANDLE       6u
#define EXWS_ERROR_IO_PENDING         997u
#define EXWS_WSAEINVAL                10022u
#define EXWS_WSAEOPNOTSUPP            10045u
#define EXWS_WSANOTINITIALISED        10093u
#define EXWS_WSASYSCALLFAILURE        10107u
#define EXWS_WSAECANCELLED            10103u
#define EXWS_SIO_NSP_NOTIFY_CHANGE    0x88000019u
#define EXWS_DUPLICATE_SAME_ACCESS    0x00000002u

/* WSATHREADID (ws2spi.h). */
typedef struct _EXWS_THREAD_ID {
    HANDLE    ThreadHandle;
    ULONG_PTR Reserved;
} EXWS_THREAD_ID;

__declspec(dllimport) int    WINAPI gethostname(char *name, int length);
__declspec(dllimport) int    WINAPI WSAGetLastError(void);
__declspec(dllimport) void   WINAPI WSASetLastError(int error);
__declspec(dllimport) int    WINAPI WSALookupServiceNextW(HANDLE lookup, DWORD controlFlags, DWORD *bufferLength,
                                                          PVOID results);
__declspec(dllimport) BOOL   WINAPI IsBadReadPtr(const void *pointer, ULONG_PTR bytes);
__declspec(dllimport) BOOL   WINAPI IsBadWritePtr(void *pointer, ULONG_PTR bytes);
__declspec(dllimport) VOID   WINAPI EnterCriticalSection(W2K_CRITICAL_SECTION *section);
__declspec(dllimport) VOID   WINAPI LeaveCriticalSection(W2K_CRITICAL_SECTION *section);
__declspec(dllimport) LONG   WINAPI InterlockedIncrement(LONG volatile *value);
__declspec(dllimport) LONG   WINAPI InterlockedDecrement(LONG volatile *value);
__declspec(dllimport) HANDLE WINAPI GetCurrentProcess(void);
__declspec(dllimport) HANDLE WINAPI GetCurrentThread(void);
__declspec(dllimport) DWORD  WINAPI GetCurrentThreadId(void);
__declspec(dllimport) BOOL   WINAPI DuplicateHandle(HANDLE sourceProcess, HANDLE source, HANDLE targetProcess,
                                                    HANDLE *target, DWORD access, BOOL inherit, DWORD options);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) DWORD  WINAPI GetLastError(void);

/* The NS_NLA provider (exwsock_nla.c). */
INT WINAPI ExWsockNlaLookupServiceNext(HANDLE lookup, DWORD controlFlags, DWORD *bufferLength, PVOID results);
INT WINAPI ExWsockNlaIoctl(HANDLE lookup, DWORD controlCode, PVOID inputBuffer, DWORD inputLength,
                           PVOID outputBuffer, DWORD outputLength, DWORD *bytesReturned, PVOID completion,
                           EXWS_THREAD_ID *threadId);

/* Is this a Windows 2000 lookup object? Windows 2000 checks the signature
   under an exception handler; the memory is checked first here. */
static W2K_NSQUERY *NlaWindows2000Query(HANDLE handle)
{
    W2K_NSQUERY *query = (W2K_NSQUERY *)handle;
    if (query == NULL || IsBadReadPtr(query, sizeof(W2K_NSQUERY)) || query->Signature != W2K_NSQUERY_SIGNATURE)
        return NULL;
    return query;
}

/* Does the provider implement NSPIoctl? On Windows 2000 only ExWsock's NS_NLA
   provider does; it is the one whose NSPLookupServiceNext is ExWsock's. */
static BOOL NlaProviderHasIoctl(const W2K_NSPROVIDER *provider)
{
    return provider != NULL && !IsBadReadPtr(provider, sizeof(W2K_NSPROVIDER)) &&
           provider->NSPLookupServiceNext == (PVOID)ExWsockNlaLookupServiceNext;
}

/* Is the provider state the last of the lookup's list (no successor)? */
static BOOL NlaLastProvider(const W2K_NSQUERY *query, const W2K_NSPROVIDERSTATE *state)
{
    return state->Links.Flink == &query->Providers;
}

/* Winsock started? gethostname into a zero-length buffer fails with
   WSAEFAULT when it is and WSANOTINITIALISED when it is not. */
static BOOL NlaWinsockStarted(void)
{
    char probe;
    return !(gethostname(&probe, 0) == EXWS_SOCKET_ERROR && WSAGetLastError() == EXWS_WSANOTINITIALISED);
}

/* XP's step for a lookup with no current provider: the provider goes to the
   end of the lookup's list and is current again. Called with the lookup
   object locked. */
static void NlaMakeCurrentAtEnd(W2K_NSQUERY *query, W2K_NSPROVIDERSTATE *state)
{
    W2K_LIST_ENTRY *link = &state->Links;
    link->Blink->Flink = link->Flink;
    link->Flink->Blink = link->Blink;
    link->Flink = &query->Providers;
    link->Blink = query->Providers.Blink;
    query->Providers.Blink->Flink = link;
    query->Providers.Blink = link;
    query->CurrentProvider = state;
}

/*===========================================================================
  WSANSPIoctl (Windows XP's WSANSPIoctl and NSQUERY::Ioctl).
===========================================================================*/
INT WINAPI ExWsockWSANSPIoctl(HANDLE hLookup, DWORD dwControlCode, LPVOID lpvInBuffer, DWORD cbInBuffer,
                              LPVOID lpvOutBuffer, DWORD cbOutBuffer, LPDWORD lpcbBytesReturned,
                              LPVOID lpCompletion)
{
    W2K_NSQUERY *query;
    W2K_NSPROVIDERSTATE *target = NULL;
    W2K_LIST_ENTRY *link;
    ULONG providersWithIoctl = 0;
    EXWS_THREAD_ID threadId;
    DWORD error;
    INT result;

    if (!NlaWinsockStarted()) {
        WSASetLastError(EXWS_WSANOTINITIALISED);
        return EXWS_SOCKET_ERROR;
    }
    if ((lpCompletion != NULL && IsBadReadPtr(lpCompletion, 16)) || lpcbBytesReturned == NULL ||
        IsBadWritePtr(lpcbBytesReturned, sizeof(DWORD))) {
        WSASetLastError(EXWS_WSAEINVAL);
        return EXWS_SOCKET_ERROR;
    }
    query = NlaWindows2000Query(hLookup);
    if (query == NULL) {
        WSASetLastError(EXWS_WSA_INVALID_HANDLE);
        return EXWS_SOCKET_ERROR;
    }
    if (query->ShuttingDown) {
        WSASetLastError(EXWS_WSAECANCELLED);
        return EXWS_SOCKET_ERROR;
    }

    /* Which of the lookup's providers implement NSPIoctl? Exactly one must.
       The lookup is counted busy while it answers, as Windows 2000's
       WSALookupServiceNext counts it around a provider call. */
    EnterCriticalSection(&query->Lock);
    for (link = query->Providers.Flink; link != &query->Providers; link = link->Flink) {
        W2K_NSPROVIDERSTATE *state = (W2K_NSPROVIDERSTATE *)link;
        if (NlaProviderHasIoctl(state->Provider)) {
            target = state;
            if (++providersWithIoctl >= 2)
                break;
        }
    }
    if (providersWithIoctl == 1)
        InterlockedIncrement(&query->CallsInProgress);
    LeaveCriticalSection(&query->Lock);
    if (providersWithIoctl == 0) {
        WSASetLastError(EXWS_WSAEOPNOTSUPP);
        return EXWS_SOCKET_ERROR;
    }
    if (providersWithIoctl >= 2) {
        WSASetLastError(EXWS_WSAEINVAL);
        return EXWS_SOCKET_ERROR;
    }

    /* The calling thread's WSATHREADID, made as Windows' ws2help makes one
       (WahOpenCurrentThread): a real handle to the thread. The provider uses
       it before it returns (an APC completion; the service duplicates it). */
    threadId.ThreadHandle = NULL;
    threadId.Reserved = GetCurrentThreadId();
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &threadId.ThreadHandle, 0,
                         FALSE, EXWS_DUPLICATE_SAME_ACCESS)) {
        result = EXWS_SOCKET_ERROR;
        error = EXWS_WSASYSCALLFAILURE;
    } else {
        result = ExWsockNlaIoctl(target->ProviderLookup, dwControlCode, lpvInBuffer, cbInBuffer, lpvOutBuffer,
                                 cbOutBuffer, lpcbBytesReturned, lpCompletion, &threadId);
        error = (result == 0) ? 0 : GetLastError();
        CloseHandle(threadId.ThreadHandle);
        if (dwControlCode == EXWS_SIO_NSP_NOTIFY_CHANGE && (result == 0 || error == EXWS_ERROR_IO_PENDING)) {
            /* XP marks the lookup; here the provider's lookup keeps the mark
               and its link to this lookup (exwsock_nsquery.h). A lookup that
               reported everything gets its provider back now. */
            ExWsockNlaNoteChangeNotification(target->ProviderLookup, query, target);
            EnterCriticalSection(&query->Lock);
            if (!query->ShuttingDown && query->CurrentProvider == NULL)
                NlaMakeCurrentAtEnd(query, target);
            LeaveCriticalSection(&query->Lock);
        }
    }

    /* Done with the lookup. If it was ended meanwhile, Windows 2000's own
       WSALookupServiceNext deletes it, as it does after its own provider
       calls: it finds the lookup ended (WSAECANCELLED) and no call left. */
    if (InterlockedDecrement(&query->CallsInProgress) == 0 && query->ShuttingDown) {
        DWORD noBuffer = 0;
        WSALookupServiceNextW(hLookup, 0, &noBuffer, NULL);
    }
    if (result != 0)
        WSASetLastError((int)error);
    return result;
}

/*===========================================================================
  The provider's side of XP's step (see the file header).
===========================================================================*/

/* The marked provider's NSPLookupServiceNext is failing (WSA_E_NO_MORE or an
   error other than WSAEFAULT): when Windows 2000 is about to leave the
   lookup without a current provider -- the state it called through is the
   last one -- the other of the provider's two states becomes current.
   Windows 2000 then finds the current provider changed during the call,
   keeps it, and ends the call with the provider's answer: its successor is
   the list's end. */
void ExWsockNsQueryKeepProvider(EXWS_NSQUERY_BINDING *binding)
{
    W2K_NSQUERY *query = NlaWindows2000Query(binding->Query);
    W2K_NSPROVIDERSTATE *state = (W2K_NSPROVIDERSTATE *)binding->ProviderState;
    W2K_NSPROVIDERSTATE *resume = (W2K_NSPROVIDERSTATE *)binding->ResumeState;

    if (query == NULL || state == NULL)
        return;
    EnterCriticalSection(&query->Lock);
    if (!query->ShuttingDown && NlaLastProvider(query, state)) {
        if (query->CurrentProvider == state) {
            resume->Links.Flink = &query->Providers;     /* no successor            */
            resume->Links.Blink = query->Providers.Blink;
            resume->Provider = state->Provider;
            resume->ProviderLookup = state->ProviderLookup;
            query->CurrentProvider = resume;
        } else if (query->CurrentProvider == resume) {
            query->CurrentProvider = state;
        }
    }
    LeaveCriticalSection(&query->Lock);
}

/* The provider's lookup is ending (WSALookupServiceEnd, or the provider's
   cleanup): the lookup object's own state is current again if the second
   one was, so that nothing of the provider's lookup stays in use. */
void ExWsockNsQueryRelease(EXWS_NSQUERY_BINDING *binding)
{
    W2K_NSQUERY *query = NlaWindows2000Query(binding->Query);
    if (query != NULL && binding->ProviderState != NULL) {
        EnterCriticalSection(&query->Lock);
        if (query->CurrentProvider == (W2K_NSPROVIDERSTATE *)binding->ResumeState)
            query->CurrentProvider = (W2K_NSPROVIDERSTATE *)binding->ProviderState;
        LeaveCriticalSection(&query->Lock);
    }
    binding->Query = NULL;
    binding->ProviderState = NULL;
}
