/*===========================================================================
  exwmiprv.h -- what the source files of ExWmiPrv.exe share:
                  exwmiprv.c            the program, the list of providers, their
                                        class factories
                  exwmiprv_desktop.c    the desktop the host runs on
                  exwmiprv_provider.c   a provider as the WMI service sees it, and
                                        the namespace as the provider sees it
                  exwmiprv_answers.c    the sink a provider's answers go to
                  exwmiprv_events.c     the same for an event provider and the
                                        sink its events go to
                  exwmiprv_objects.c    lists written into an object by a handle
                  exwmiprv_imports.c    what a provider's DLL gets in place of a
                                        function of Windows 2000's
                  exwmiprv_printers.c   the printer library's commands
                  exwmiprv_drivers.c    the host's own provider, for drivers' methods
                  exwmiprv_register.c   the classes put into WMI's database, and
                                        taken out of it
===========================================================================*/
#ifndef EXWMIPRV_H
#define EXWMIPRV_H

#include "exwmi.h"

__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) HANDLE  WINAPI GetCurrentThread(void);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID   WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) INT     WINAPI lstrcmpW(LPCWSTR first, LPCWSTR second);
__declspec(dllimport) INT     WINAPI lstrcmpiW(LPCWSTR first, LPCWSTR second);
__declspec(dllimport) LONG    WINAPI InterlockedIncrement(LONG volatile *value);
__declspec(dllimport) LONG    WINAPI InterlockedDecrement(LONG volatile *value);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *target, LONG value);
__declspec(dllimport) void    WINAPI InitializeCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI DeleteCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI EnterCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI LeaveCriticalSection(PVOID section);
__declspec(dllimport) BOOL    WINAPI OpenThreadToken(HANDLE thread, DWORD access, BOOL openAsSelf, HANDLE *token);
__declspec(dllimport) BSTR    WINAPI SysAllocString(LPCWSTR text);
__declspec(dllimport) BSTR    WINAPI SysAllocStringLen(LPCWSTR text, UINT characters);
__declspec(dllimport) void    WINAPI SysFreeString(BSTR text);

#define HEAP_ZERO_MEMORY_               0x00000008UL
#define TOKEN_IMPERSONATE_              0x0004UL
#define TOKEN_QUERY_                    0x0008UL
#define TOKEN_ADJUST_PRIVILEGES_        0x0020UL

typedef HANDLE HKEY;
#define HKEY_LOCAL_MACHINE_             ((HKEY)(ULONG_PTR)0x80000002UL)

typedef ULONG_PTR CRITICAL_SECTION_[8];         /* CRITICAL_SECTION is 24 bytes */

/*---------------------------------------------------------------------------
  A provider in the host.
---------------------------------------------------------------------------*/
typedef struct _PROVIDER_INIT PROVIDER_INIT;                            /* IWbemProviderInit */
typedef struct {
    EXWMI_UNKNOWN_METHODS(PROVIDER_INIT);
    HRESULT (WINAPI *Initialize)(PROVIDER_INIT *self, LPWSTR user, LONG flags, LPWSTR namespaceName, LPWSTR locale,
                                 WBEM_SERVICES *services, PVOID context, PVOID initSink);
} PROVIDER_INIT_METHODS;
struct _PROVIDER_INIT { const PROVIDER_INIT_METHODS *Methods; };

/* The namespace as a provider sees it. */
typedef struct _GIVEN_NAMESPACE {
    WBEM_SERVICES  Services;                    /* what the provider calls                             */
    LONG volatile  References;
    WBEM_SERVICES *OfTheService;                /* the proxy of the service's namespace                */
    BOOL volatile  IsOver;                      /* the service has let the provider go                 */
} GIVEN_NAMESPACE;

/* The programs that listen to an event provider (exwmiprv_events.c). */
typedef struct _AUDIENCE AUDIENCE;

/* The provider as the service sees it. */
typedef struct _HOSTED_PROVIDER {
    COM_UNKNOWN          Identity;              /* what the service calls ...                          */
    PROVIDER_INIT        Init;
    WBEM_EVENT_PROVIDER  Events;
    WBEM_QUERY_SINK      Queries;
    WBEM_SERVICES        Requests;
    LONG volatile        References;
    COM_UNKNOWN         *Provider;              /* ... and the provider's own object behind it         */
    PROVIDER_INIT       *ProviderInit;          /* NULL, as the next three: it has no such interface   */
    WBEM_EVENT_PROVIDER *ProviderEvents;
    WBEM_QUERY_SINK     *ProviderQueries;
    WBEM_SERVICES       *ProviderServices;
    GIVEN_NAMESPACE     *Namespace;             /* what it was given at its start; NULL before         */
    AUDIENCE            *Audience;              /* an event provider's                                 */
} HOSTED_PROVIDER;

/* The hosted provider one of whose stand-ins is called. */
#define HOSTED_OF(field, self) ((HOSTED_PROVIDER *)((BYTE *)(self) - __builtin_offsetof(HOSTED_PROVIDER, field)))

/* exwmiprv.c */
extern const EXWMI_GUID kIidUnknown;
extern const WCHAR g_providersKey[];            /* HKLM: the providers Setup has entered */

/* exwmiprv_desktop.c: the process COM starts starts the host, which first is where
   the WMI service is and then on the user's desktop. */
#define SERVE_SWITCH                    L"/serve"
BOOL StartHost(void);
void MeetTheService(LPCWSTR arguments);
void LeaveTheService(void);
void TellTheStarter(void);

/* exwmiprv_provider.c: the object handed to the WMI service for a provider's own
   (which it keeps a reference to), and how many of them there are. */
HRESULT WrapProvider(COM_UNKNOWN *provider, const EXWMI_GUID *interfaceId, PVOID *object);
extern LONG volatile g_providersAlive;

/* exwmiprv_answers.c: IWbemServices of a hosted provider. */
extern const WBEM_SERVICES_METHODS g_requestMethods;

/* exwmiprv_events.c: what the service asks an event provider for. */
AUDIENCE *MakeAudience(void);
void      ReleaseAudience(AUDIENCE *audience);
HRESULT   StartEvents(HOSTED_PROVIDER *hosted, WBEM_OBJECT_SINK *sink, LONG flags);
HRESULT   AddQuery(HOSTED_PROVIDER *hosted, DWORD id, LPWSTR language, LPWSTR text);
HRESULT   RemoveQuery(HOSTED_PROVIDER *hosted, DWORD id);
/* Set when the service may have queries it has not told this host of. */
extern BOOL volatile g_queriesMayBeUnknown;

/* exwmiprv_objects.c: once, before the first provider; and for each class a
   provider is given. */
void PrepareToTeachObjects(void);
void TeachObjects(WBEM_OBJECT *object);

/* exwmiprv_imports.c: once for each provider's DLL, after it is loaded. */
void PrepareProviderModule(HMODULE module);

/* exwmiprv_printers.c: PrintUIEntryW, as Windows XP's provider calls it. */
DWORD WINAPI PrinterCommand(HANDLE window, HMODULE instance, LPCWSTR commandLine, UINT show);

/* exwmiprv_drivers.c: the class object of a provider of this program's own, as a
   provider's DLL gives it (DllGetClassObject). */
HRESULT WINAPI GetOwnProviderClass(const EXWMI_GUID *classId, const EXWMI_GUID *interfaceId, PVOID *object);

/* exwmiprv_register.c: "/register" and "/unregister". */
HRESULT RegisterClasses(void);
HRESULT UnregisterClasses(void);

#endif /* EXWMIPRV_H */
