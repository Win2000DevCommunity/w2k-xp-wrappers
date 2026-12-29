/*===========================================================================
  exwmiprv_insidewmi.c -- what a provider needs that Windows XP runs in the process of
                          its WMI service (HostingModel "WmiCore"): the consumers and
                          classes of root\subscription.

  WHY
  ---
  Nearly all of Windows XP's providers run in a provider host there, too, and find here
  what they are used to. A few are loaded by the service into itself and count on that:
    - A namespace such a provider connects to is the service's own object there, not a
      proxy of it. updprov.dll, the consumer that writes objects, asks the namespace for
      IClientSecurity, which every proxy has; where it gets one, it has no way to write
      an object of trnsprov.dll's, and does not expect that (its next step is a call
      through a null pointer). It gets such an object from the locator, and from the
      class with which it registers as a program that gives events.
    - One of these providers makes another one in its own process
      (CLSCTX_INPROC_SERVER). That is how updprov.dll writes trnsprov.dll's objects past
      the service: both ways lead to the same objects, in the library's memory.
    - When the service has something to tell a consumer it calls it, as itself, and in the
      same process nothing has to be done for that. fwdprov.dll takes the identity of the
      caller (CoImpersonateClient) and works on. From Windows 2000's service this is one
      nobody may act with (the level "identify"); a thread with it cannot even make a COM
      object (E_UNEXPECTED).
    - Windows XP's classes of events have two properties more, from __Event. fwdprov.dll
      makes an event of what another computer has sent, with SECURITY_DESCRIPTOR in it: who
      may get it. It does not start when its class does not have that.

  HOW IT IS DONE HERE
  -------------------
  This program is not the service, but it works for the same account, and all of these
  providers are in it. So two functions of COM's come here (exwmiprv_imports.c). Their
  CoCreateInstance gives them
    - a locator and an IWbemDecoupledBasicEventProvider whose namespaces are what the
      host gives a provider at its start (exwmiprv_namespace.c): without IClientSecurity;
    - another provider of the list (exwmiprv.c) as an object of this process.
  Everything else is COM's. CoImpersonateClient leaves the thread its own identity when the
  caller is the service itself: the account is the same. And a class of events gets the two
  properties when one of these providers asks for it (exwmiprv_namespace.c); in the service
  the time is put in (modules/exwbem/exwbem_eventtime.c).
===========================================================================*/
#include "exwmiprv.h"
#include "exwmidecoupled.h"

__declspec(dllimport) HRESULT WINAPI CoCreateInstance(const EXWMI_GUID *classId, PVOID outer, DWORD context,
                                                      const EXWMI_GUID *interfaceId, PVOID *object);
__declspec(dllimport) HRESULT WINAPI CoImpersonateClient(void);
__declspec(dllimport) HRESULT WINAPI CoRevertToSelf(void);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) BOOL    WINAPI OpenProcessToken(HANDLE process, DWORD access, HANDLE *token);
__declspec(dllimport) BOOL    WINAPI GetTokenInformation(HANDLE token, DWORD informationClass, PVOID information, DWORD length,
                                                         PDWORD returned);
__declspec(dllimport) BOOL    WINAPI EqualSid(PVOID first, PVOID second);

#define TOKEN_USER_CLASS                1u              /* TokenUser */
#define SID_BYTES_AT_MOST               68u
#define CLSCTX_INPROC_SERVER_           0x1u

static const EXWMI_GUID kClsidWbemLocator = EXWMI_CLSID_WBEM_LOCATOR;
static const EXWMI_GUID kIidWbemLocator =   EXWMI_IID_WBEM_LOCATOR;
static const EXWMI_GUID kClsidEvents =      EXWMI_CLSID_DECOUPLED_EVENTS;
static const EXWMI_GUID kIidEvents =        EXWMI_IID_DECOUPLED_EVENTS;
static const EXWMI_GUID kIidRegistrar =     EXWMI_IID_DECOUPLED_REGISTRAR;

/*---------------------------------------------------------------------------
  CoImpersonateClient.
---------------------------------------------------------------------------*/
typedef struct { PVOID Sid; DWORD Attributes; BYTE Room[SID_BYTES_AT_MOST]; } TOKEN_USER_;

static BOOL UserOf(HANDLE token, TOKEN_USER_ *user)
{
    DWORD returned;
    BOOL isKnown = GetTokenInformation(token, TOKEN_USER_CLASS, user, sizeof(*user), &returned);
    CloseHandle(token);
    return isKnown;
}

/* The identity of anybody else that nobody may act with stays what it is. A thread that has
   such a one is not allowed to open this process's token, so it is given back first. */
HRESULT WINAPI ImpersonateInsideWmi(void)
{
    TOKEN_USER_ caller, own;
    HANDLE token;
    BOOL isCallerKnown;
    HRESULT result = CoImpersonateClient();
    if (EXWMI_FAILED(result) || MayActWithIdentity()) return result;
    isCallerKnown = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY_, TRUE, &token) && UserOf(token, &caller);
    CoRevertToSelf();
    if (isCallerKnown && OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY_, &token) && UserOf(token, &own) && EqualSid(caller.Sid, own.Sid)) return result;
    return CoImpersonateClient();
}

/*---------------------------------------------------------------------------
  The way into the service.
---------------------------------------------------------------------------*/

/* The service's namespace, `connected`, in the form the host gives a provider; the reference
   to it goes over. */
static HRESULT GiveAsInside(HRESULT connected, WBEM_SERVICES *ofTheService, WBEM_SERVICES **services)
{
    HRESULT result;
    if (EXWMI_FAILED(connected)) return connected;
    result = GiveNamespace(ofTheService, TRUE, services);
    ofTheService->Methods->Release(ofTheService);
    return result;
}

/*---------------------------------------------------------------------------
  The locator. It has nothing of its own, so there is one, for as long as the program
  runs.
---------------------------------------------------------------------------*/
static HRESULT WINAPI LocatorQueryInterface(WBEM_LOCATOR *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    *object = ExWmiSameGuid(interfaceId, &kIidUnknown) || ExWmiSameGuid(interfaceId, &kIidWbemLocator) ? self : NULL;
    return *object != NULL ? S_OK_ : E_NOINTERFACE_;
}
static ULONG WINAPI LocatorAddRef(WBEM_LOCATOR *self)  { (void)self; return 2; }
static ULONG WINAPI LocatorRelease(WBEM_LOCATOR *self) { (void)self; return 1; }

static HRESULT WINAPI LocatorConnectServer(WBEM_LOCATOR *self, BSTR path, BSTR user, BSTR password, BSTR locale, LONG flags,
                                           BSTR authority, PVOID context, WBEM_SERVICES **services)
{
    WBEM_LOCATOR *ofWindows;
    WBEM_SERVICES *ofTheService = NULL;
    HRESULT result;
    (void)self;
    if (services == NULL) return E_POINTER_;
    *services = NULL;
    result = CoCreateInstance(&kClsidWbemLocator, NULL, CLSCTX_INPROC_SERVER_, &kIidWbemLocator, (PVOID *)&ofWindows);
    if (EXWMI_FAILED(result)) return result;
    result = ofWindows->Methods->ConnectServer(ofWindows, path, user, password, locale, flags, authority, context, &ofTheService);
    ofWindows->Methods->Release(ofWindows);
    return GiveAsInside(result, ofTheService, services);
}

static const WBEM_LOCATOR_METHODS kLocatorMethods = { LocatorQueryInterface, LocatorAddRef, LocatorRelease, LocatorConnectServer };
static WBEM_LOCATOR g_locator = { &kLocatorMethods };

/*---------------------------------------------------------------------------
  The registration of a program that gives events: ExWbem.dll's (exwbem_registrar.c),
  behind an object that only changes the namespace.
---------------------------------------------------------------------------*/
typedef struct {
    DECOUPLED_EVENTS  Interface;
    LONG volatile     References;
    DECOUPLED_EVENTS *Behind;
} EVENTS_INSIDE;
#define BEHIND(self) (((EVENTS_INSIDE *)(self))->Behind)

static HRESULT WINAPI EventsQueryInterface(DECOUPLED_EVENTS *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidRegistrar) &&
        !ExWmiSameGuid(interfaceId, &kIidEvents)) return E_NOINTERFACE_;
    *object = self;
    InterlockedIncrement(&((EVENTS_INSIDE *)self)->References);
    return S_OK_;
}
static ULONG WINAPI EventsAddRef(DECOUPLED_EVENTS *self) { return (ULONG)InterlockedIncrement(&((EVENTS_INSIDE *)self)->References); }
static ULONG WINAPI EventsRelease(DECOUPLED_EVENTS *self)
{
    LONG remaining = InterlockedDecrement(&((EVENTS_INSIDE *)self)->References);
    if (remaining == 0) {
        BEHIND(self)->Methods->Release(BEHIND(self));
        HeapFree(GetProcessHeap(), 0, self);
    }
    return (ULONG)remaining;
}
static HRESULT WINAPI EventsRegister(DECOUPLED_EVENTS *self, LONG flags, PVOID context, LPCWSTR user, LPCWSTR locale, LPCWSTR scope,
                                     LPCWSTR registration, COM_UNKNOWN *provider)
{
    return BEHIND(self)->Methods->Register(BEHIND(self), flags, context, user, locale, scope, registration, provider);
}
static HRESULT WINAPI EventsUnRegister(DECOUPLED_EVENTS *self) { return BEHIND(self)->Methods->UnRegister(BEHIND(self)); }
static HRESULT WINAPI EventsGetSink(DECOUPLED_EVENTS *self, LONG flags, PVOID context, WBEM_OBJECT_SINK **sink)
{
    return BEHIND(self)->Methods->GetSink(BEHIND(self), flags, context, sink);
}
static HRESULT WINAPI EventsGetService(DECOUPLED_EVENTS *self, LONG flags, PVOID context, WBEM_SERVICES **services)
{
    WBEM_SERVICES *ofTheService = NULL;
    HRESULT result = BEHIND(self)->Methods->GetService(BEHIND(self), flags, context, services != NULL ? &ofTheService : NULL);
    return GiveAsInside(result, ofTheService, services);
}

static HRESULT MakeEventsInside(const EXWMI_GUID *interfaceId, PVOID *object)
{
    static const DECOUPLED_EVENTS_METHODS methods = {
        EventsQueryInterface, EventsAddRef, EventsRelease, EventsRegister, EventsUnRegister, EventsGetSink, EventsGetService
    };
    EVENTS_INSIDE *events = (EVENTS_INSIDE *)HeapAlloc(GetProcessHeap(), 0, sizeof(*events));
    HRESULT result;
    if (events == NULL) return WBEM_E_OUT_OF_MEMORY_;
    events->Interface.Methods = &methods;
    events->References = 1;
    result = CoCreateInstance(&kClsidEvents, NULL, CLSCTX_INPROC_SERVER_, &kIidEvents, (PVOID *)&events->Behind);
    if (EXWMI_FAILED(result)) {
        HeapFree(GetProcessHeap(), 0, events);
        return result;
    }
    result = EventsQueryInterface(&events->Interface, interfaceId, object);
    EventsRelease(&events->Interface);
    return result;
}

/*---------------------------------------------------------------------------
  CoCreateInstance.
---------------------------------------------------------------------------*/
/* What sends and receives messages comes from a library that needs something, too. */
static void PrepareMessages(void)
{
    HMODULE library = GetModuleHandleW(L"wmimsg.dll");
    if (library != NULL) PrepareLibrary(library, LIBRARY_OF_MESSAGES);
}

HRESULT WINAPI CreateInsideWmi(const EXWMI_GUID *classId, PVOID outer, DWORD context, const EXWMI_GUID *interfaceId, PVOID *object)
{
    HRESULT result;
    if (outer == NULL && ExWmiSameGuid(classId, &kClsidWbemLocator)) return LocatorQueryInterface(&g_locator, interfaceId, object);
    if (outer == NULL && (context & CLSCTX_INPROC_SERVER_) != 0) {
        if (ExWmiSameGuid(classId, &kClsidEvents)) return MakeEventsInside(interfaceId, object);
        result = MakeProviderHere(classId, interfaceId, object);
        if (result != REGDB_E_CLASSNOTREG_) return result;
    }
    result = CoCreateInstance(classId, outer, context, interfaceId, object);
    PrepareMessages();
    return result;
}
