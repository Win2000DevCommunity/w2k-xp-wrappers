/*===========================================================================
  exwbem_filters.c -- WMI's event system and a provider's process that has ended.

  WHY
  ---
  Every process with an event provider in it holds a copy of what the event system
  is waiting for from that provider (fastprox.dll's and wbemess.dll's CFilterProxy):
  an event nobody asks for need not leave the process. The event system keeps the
  copies up to date through IWbemFilterProxy, one for each process. Windows 2000's
  own providers live in the service's process; those of Windows XP's classes live
  in ExWmiPrv.exe.

  When such a process ends without having said good-bye -- an error in a provider
  ends it --, Windows 2000's event system keeps its interface for ever
  (CProviderSinkServer, wbemess.dll 1.50.1085.100): it calls it with every change,
  writes "Unable to lock a remote provider proxy" into its log and gives up what it
  was doing. A provider that is registered anew, or a class that is deleted, makes
  it go through all providers; with a dozen dead processes that took seconds for
  each class. (Windows XP's service watches its provider hosts and forgets what
  belonged to one that has ended.)

  HOW IT IS DONE HERE
  -------------------
  The interface's proxy has one of this module's in front (exwbem_proxy.c). A
  process that is gone waits for nothing any more, and there is nothing to keep up
  to date: the first call that finds it gone, and every one after it, is a success,
  the later ones without asking.
===========================================================================*/
#include "exwbem.h"
#include "exwmiclient.h"

typedef struct _FILTER_PROXY FILTER_PROXY;                              /* IWbemFilterProxy */
typedef struct {
    EXWMI_UNKNOWN_METHODS(FILTER_PROXY);
    HRESULT (WINAPI *Initialize)(FILTER_PROXY *self, PVOID classes, PVOID eventTarget);
    HRESULT (WINAPI *Lock)(FILTER_PROXY *self);
    HRESULT (WINAPI *Unlock)(FILTER_PROXY *self);
    HRESULT (WINAPI *AddFilter)(FILTER_PROXY *self, PVOID context, LPCWSTR query, DWORD id);
    HRESULT (WINAPI *RemoveFilter)(FILTER_PROXY *self, PVOID context, DWORD id);
    HRESULT (WINAPI *RemoveAllFilters)(FILTER_PROXY *self, PVOID context);
    HRESULT (WINAPI *AddDefinitionQuery)(FILTER_PROXY *self, PVOID context, LPCWSTR query);
    HRESULT (WINAPI *RemoveAllDefinitionQueries)(FILTER_PROXY *self, PVOID context);
    HRESULT (WINAPI *Disconnect)(FILTER_PROXY *self);
} FILTER_PROXY_METHODS;
struct _FILTER_PROXY { const FILTER_PROXY_METHODS *Methods; };

/* A call that has come back: from a process that is gone it is a success. */
static HRESULT Answered(FILTER_PROXY *self, HRESULT result)
{
    if (!ExWmiIsProcessGone(result)) return result;
    ExwbemProxyOf(self)->IsProcessGone = TRUE;
    return S_OK_;
}

/* Each method: nothing to do for a process that is gone. `parameters` declares
   them, `arguments` passes them on. */
#define FILTER_METHOD(method, parameters, arguments) \
static HRESULT WINAPI Filters##method parameters \
{ \
    FILTER_PROXY *generated = (FILTER_PROXY *)ExwbemProxyOf(self)->Generated; \
    if (ExwbemProxyOf(self)->IsProcessGone) return S_OK_; \
    return Answered(self, generated != NULL ? generated->Methods->method arguments : RPC_E_DISCONNECTED_); \
}
FILTER_METHOD(Lock, (FILTER_PROXY *self), (generated))
FILTER_METHOD(Unlock, (FILTER_PROXY *self), (generated))
FILTER_METHOD(AddFilter, (FILTER_PROXY *self, PVOID context, LPCWSTR query, DWORD id), (generated, context, query, id))
FILTER_METHOD(RemoveFilter, (FILTER_PROXY *self, PVOID context, DWORD id), (generated, context, id))
FILTER_METHOD(RemoveAllFilters, (FILTER_PROXY *self, PVOID context), (generated, context))
FILTER_METHOD(AddDefinitionQuery, (FILTER_PROXY *self, PVOID context, LPCWSTR query), (generated, context, query))
FILTER_METHOD(RemoveAllDefinitionQueries, (FILTER_PROXY *self, PVOID context), (generated, context))
FILTER_METHOD(Disconnect, (FILTER_PROXY *self), (generated))

/* The first call: whoever makes it has to know that it did not arrive. */
static HRESULT WINAPI FiltersInitialize(FILTER_PROXY *self, PVOID classes, PVOID eventTarget)
{
    FILTER_PROXY *generated = (FILTER_PROXY *)ExwbemProxyOf(self)->Generated;
    return generated != NULL ? generated->Methods->Initialize(generated, classes, eventTarget) : RPC_E_DISCONNECTED_;
}

static const FILTER_PROXY_METHODS kFilterMethods = {
    (HRESULT (WINAPI *)(FILTER_PROXY *, const EXWMI_GUID *, PVOID *))ExwbemProxyQueryInterface,
    (ULONG (WINAPI *)(FILTER_PROXY *))ExwbemProxyAddRef, (ULONG (WINAPI *)(FILTER_PROXY *))ExwbemProxyRelease,
    FiltersInitialize, FiltersLock, FiltersUnlock, FiltersAddFilter, FiltersRemoveFilter, FiltersRemoveAllFilters,
    FiltersAddDefinitionQuery, FiltersRemoveAllDefinitionQueries, FiltersDisconnect
};

const FRONTED_INTERFACE g_frontedFilters = {
    { 0x60E512D4, 0xC47B, 0x11D2, { 0xB3, 0x38, 0x00, 0x10, 0x5A, 0x1F, 0x4A, 0xAF } },
    { 0x3F0D4B1E, 0x6C52, 0x4B0E, { 0x9A, 0x6B, 0x7E, 0x1D, 0x5C, 0x2A, 0x8F, 0x41 } },
    &kFilterMethods,
    L"{60E512D4-C47B-11D2-B338-00105A1F4AAF}", L"{3F0D4B1E-6C52-4B0E-9A6B-7E1D5C2A8F41}",
    L"WMI's event system and the processes of its providers (ExWrapper)"
};
