/*===========================================================================
  exwbem_requestqueue.c -- a request that the WMI core puts into its queue a second time.

  Everything a program asks of WMI becomes a request in one queue of the core (wbemcore.dll;
  the queue is CExecQueue of wbemcomn.dll): a list in which each request points to the one
  after it, and threads that take the requests out and do them.

  When a provider answers with an error that is not one of WMI's own (its process has ended,
  it has no memory ...), Windows 2000's core loads the provider anew and puts THE SAME request
  into the queue again (CProviderRequest::Execute, CCommonProviderCacheRecord::Reschedule).
  That request still points to the one that came after it the first time. Who becomes the
  last one is written down by the queue, but the pointer in the request is left as it is
  (CExecQueue::Enqueue, ::EnqueueWithoutSleep): the list now goes on behind its end, with a
  request that has long been answered and deleted. Its memory is free or, since the requests
  are of a few sizes only, already another request that a thread is working at. That one is
  done twice, deleted twice, and linked into a ring. What one sees of it: the service runs
  for ever with the queue's lock in its hands, and every program that asks WMI something
  stands still; or the service ends with an access violation (event 7031).

  WHAT WINDOWS XP DOES (wbemcore.dll 5.1.2600.5512, read with its symbols)
  Its core has a queue of its own (CCoreQueue) and puts every request into it once: the
  provider's error goes to the program. So on Windows XP a request in the queue never knows
  of one that came after it earlier.

  Here the same holds for Windows 2000's core: whatever comes into its queue has nobody after
  it until the queue says so, as a new request. The two ways into the queue are imports of
  wbemcore.dll (the one of them through the table of the class's methods), changed in memory.
  The event system (wbemess.dll) makes a new request for each delivery and needs nothing.
===========================================================================*/
#include "exwbem.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);

#define THISCALL                __attribute__((thiscall))       /* a C++ method: the object in ECX */

/* The beginning of wbemcomn.dll's CExecRequest. */
typedef struct QUEUED_REQUEST {
    const void            *Methods;
    HANDLE                 WhenDone;            /* an event, or NULL */
    struct QUEUED_REQUEST *Next;                /* who comes after it in the queue */
} QUEUED_REQUEST;

typedef HRESULT (THISCALL *PUT_INTO_QUEUE)(PVOID queue, QUEUED_REQUEST *request, HANDLE *whenDone);
static PUT_INTO_QUEUE g_enqueue, g_enqueueWithoutSleep;

/* The core passes on what its `new` has given it, which is NULL when there is no memory. The
   answer is the queue's own for a request that could not be made. */
static HRESULT PutIntoQueue(PUT_INTO_QUEUE enqueue, PVOID queue, QUEUED_REQUEST *request, HANDLE *whenDone)
{
    if (request == NULL) return WBEM_E_OUT_OF_MEMORY_;
    request->Next = NULL;
    return enqueue(queue, request, whenDone);
}

static HRESULT THISCALL Enqueue(PVOID queue, QUEUED_REQUEST *request, HANDLE *whenDone)
{
    return PutIntoQueue(g_enqueue, queue, request, whenDone);
}

static HRESULT THISCALL EnqueueWithoutSleep(PVOID queue, QUEUED_REQUEST *request, HANDLE *whenDone)
{
    return PutIntoQueue(g_enqueueWithoutSleep, queue, request, whenDone);
}

/* Each time the service makes its event system: it may have loaded its libraries anew. */
void ExwbemPrepareRequestQueue(void)
{
    HMODULE core = GetModuleHandleW(L"wbemcore.dll");
    if (core == NULL) return;
    ExCoreRedirectImport(core, "wbemcomn.dll", "?Enqueue@CExecQueue@@UAEJPAVCExecRequest@@PAPAX@Z", Enqueue, (PVOID *)&g_enqueue);
    ExCoreRedirectImport(core, "wbemcomn.dll", "?EnqueueWithoutSleep@CExecQueue@@QAEJPAVCExecRequest@@PAPAX@Z", EnqueueWithoutSleep,
                         (PVOID *)&g_enqueueWithoutSleep);
}
