/*===========================================================================
  xpwmiclassestest_providers.c -- the part "/providers" of XPWMIC.EXE: the providers WMI has
                                  loaded, as objects (root\cimv2:Msft_Providers), and the
                                  events about them (Msft_WmiProvider_OperationEvent).

  The provider that pings (Win32_PingStatus) is looked at, asked, suspended, unloaded and
  loaded again: it answers without the network, and nothing else needs it. What its object
  says is compared with what is known otherwise: which process it runs in, how often it has
  been asked, by whom.

  Where the two systems differ: Windows XP has its providers in hosts by who they work as,
  ExWrapper has one host.
===========================================================================*/
#include "xpwmiclassestest.h"
#include "xpwmiclassestest_nocom.h"

#define PINGER                      L"WMIPingProvider"
#define PING                        L"SELECT * FROM Win32_PingStatus WHERE Address='127.0.0.1'"
#define PING_CLASS                  L"Win32_PingStatus"
#define PING_PATH                   L"Win32_PingStatus.Address=\"127.0.0.1\",BufferSize=32,NoFragmentation=FALSE,RecordRoute=0,ResolveAddressNames=FALSE," \
                                    L"SourceRoute=\"\",SourceRouteType=0,Timeout=1000,TimestampRoute=0,TimeToLive=80,TypeofService=0"
#define SUBSYSTEM                   L"Msft_ProviderSubSystem"
#define CLOCK_PROVIDER              L"Win32ClockProvider"
#define WBEM_E_PROVIDER_SUSPENDED_  0x80041081u
#define WBEM_E_PROVIDER_DISABLED_   0x8004108Au
#define WBEM_E_NOT_FOUND__          0x80041002u
#define WBEM_E_ACCESS_DENIED_       0x80041003u
#define WBEM_E_PROVIDER_LOAD_FAILURE_ 0x80041013u
#define REGDB_E_CLASSNOTREG_        0x80040154u
#define IN_THE_SERVICE              1u                  /* HostingSpecification: "WmiCore" */
#define IN_XPS_HOST                 8u                  /* "NetworkServiceHost"            */
#define IN_EXWRAPPERS_HOST          5u                  /* "LocalSystemHost"               */

/*---------------------------------------------------------------------------
  The objects.
---------------------------------------------------------------------------*/
/* The one of a loaded provider, the caller's to release, or NULL. */
static BOOL Says(WBEM_OBJECT *object, LPCWSTR property, LPCWSTR expected)
{
    BSTR text = TextOf(object, property);
    BOOL isSo = text != NULL && lstrcmpiW(text, expected) == 0;
    SysFreeString(text);
    return isSo;
}

/* `user`: NULL for a provider that is there only once. */
static WBEM_OBJECT *LoadedFor(LPCWSTR namespaceName, LPCWSTR name, LPCWSTR user)
{
    static FOUND found;
    WBEM_OBJECT *object = NULL;
    DWORD index;
    Find(g_cimv2, L"SELECT * FROM Msft_Providers", &found);
    if (EXWMI_FAILED(found.Result)) Info("Msft_Providers has failed", (DWORD)found.Result);
    for (index = 0; index < found.Count && object == NULL; index++) {
        WBEM_OBJECT *one = found.Object[index];
        if (!Says(one, L"Provider", name) || !Says(one, L"Namespace", namespaceName) || (user != NULL && !Says(one, L"User", user))) continue;
        object = one;
        object->Methods->AddRef(object);
    }
    Forget(&found);
    return object;
}
static WBEM_OBJECT *Loaded(LPCWSTR namespaceName, LPCWSTR name) { return LoadedFor(namespaceName, name, NULL); }

static BOOL IsLoaded(LPCWSTR name)
{
    WBEM_OBJECT *object = Loaded(L"root\\cimv2", name);
    Release(object);
    return object != NULL;
}

static DWORD CountOf(LPCWSTR name, LPCWSTR counter)
{
    WBEM_OBJECT *object = Loaded(L"root\\cimv2", name);
    DWORD count = NumberIn(object, counter);
    Release(object);
    return count;
}

/* How the pinging ends: an error, or how many answers there are. */
static DWORD Ping(void)
{
    static FOUND found;
    DWORD count;
    Find(g_cimv2, PING, &found);
    count = found.Count;
    Forget(&found);
    return EXWMI_FAILED(found.Result) ? (DWORD)found.Result : count;
}

static void SamePropertyText(WBEM_OBJECT *object, LPCWSTR property, const char *check, LPCWSTR expected)
{
    BSTR text = TextOf(object, property);
    SameText(check, text, expected);
    SysFreeString(text);
}

/*---------------------------------------------------------------------------
  What an object says.
---------------------------------------------------------------------------*/
static void CheckDefinitions(void)
{
    WBEM_OBJECT *definition = GetOne(g_cimv2, L"Msft_Providers");
    if (Check(definition != NULL, "Msft_Providers", 0))
        CheckMembers(definition, L"Namespace User Locale Provider TransactionIdentifier HostingSpecification HostingGroup HostProcessIdentifier "
                                 L"ProviderOperation_GetObjectAsync ProviderOperation_ValidateSubscription Suspend() Resume() UnLoad() Load()");
    Release(definition);
    definition = GetOne(g_cimv2, L"Msft_WmiProvider_Counters");
    if (Check(definition != NULL, "Msft_WmiProvider_Counters", 0))
        CheckMembers(definition, L"ProviderOperation_ExecQueryAsync ProviderOperation_ExecMethodAsync ProviderOperation_AccessCheck ProviderOperation_NewQuery");
    Release(definition);
}

static void CheckPinger(void)
{
    static WCHAR path[TEXT_CHARACTERS];
    WBEM_OBJECT *object, *again, *process;
    BSTR ownPath;
    DWORD asked, askedOfAll, got;

    Same("a ping", Ping(), 1);
    object = Loaded(L"root\\cimv2", PINGER);
    if (!Check(object != NULL, "its provider is loaded", 0)) return;
    SamePropertyText(object, L"User", "for no user of its own", L"");
    SamePropertyText(object, L"Locale", "for no language of its own", L"");
    SamePropertyText(object, L"TransactionIdentifier", "TransactionIdentifier", L"");
    Same("HostingSpecification", NumberIn(object, L"HostingSpecification"), IS_WINDOWS_XP() ? IN_XPS_HOST : IN_EXWRAPPERS_HOST);
    SamePropertyText(object, L"HostingGroup", "HostingGroup", IS_WINDOWS_XP() ? L"DefaultNetworkServiceHost" : L"DefaultLocalSystemHost");
    SetText(path, L"Win32_Process.Handle=\"");
    AppendNumber(path, NumberIn(object, L"HostProcessIdentifier"));
    Append(path, L"\"");
    process = GetOne(g_cimv2, path);
    SamePropertyText(process, L"Name", "the process it runs in", IS_WINDOWS_XP() ? L"wmiprvse.exe" : L"ExWmiPrv.exe");
    Release(process);

    ownPath = TextOf(object, L"__RELPATH");
    again = ownPath != NULL ? GetOne(g_cimv2, ownPath) : NULL;
    if (Check(again != NULL, "the same object by its path", 0)) {
        SamePropertyText(again, L"Provider", "... is this provider", PINGER);
        Same("... in this process", NumberIn(again, L"HostProcessIdentifier"), NumberIn(object, L"HostProcessIdentifier"));
    }
    Release(again);
    SysFreeString(ownPath);
    again = GetOne(g_cimv2, L"Msft_Providers.HostingGroup=\"\",HostingSpecification=1,Locale=\"\",Namespace=\"root\\\\cimv2\",Provider=\"Nobody\","
                            L"TransactionIdentifier=\"\",User=\"\"");
    Check(again == NULL, "none that is not there", 0);
    Release(again);

    asked = NumberIn(object, L"ProviderOperation_ExecQueryAsync");
    got = NumberIn(object, L"ProviderOperation_GetObjectAsync");
    Release(object);
    object = GetOne(g_cimv2, L"Msft_WmiProvider_Counters=@");
    askedOfAll = NumberIn(object, L"ProviderOperation_ExecQueryAsync");
    Release(object);
    Ping();
    Ping();
    Release(GetOne(g_cimv2, PING_PATH));
    Same("two queries more", CountOf(PINGER, L"ProviderOperation_ExecQueryAsync") - asked, 2);
    Same("one object more", CountOf(PINGER, L"ProviderOperation_GetObjectAsync") - got, 1);
    object = GetOne(g_cimv2, L"Msft_WmiProvider_Counters=@");
    Check(NumberIn(object, L"ProviderOperation_ExecQueryAsync") - askedOfAll >= 2, "all of them have been asked more, too",
          NumberIn(object, L"ProviderOperation_ExecQueryAsync") - askedOfAll);
    Release(object);
}

/* One in the service itself: the one that answers here. */
static void CheckInService(void)
{
    WBEM_OBJECT *object = Loaded(L"root\\cimv2", SUBSYSTEM), *service;
    if (!Check(object != NULL, "the provider of these objects is one, too", 0)) return;
    Same("... in the service", NumberIn(object, L"HostingSpecification"), IN_THE_SERVICE);
    SamePropertyText(object, L"HostingGroup", "... in no group", L"");
    service = GetOne(g_cimv2, L"Win32_Service.Name=\"winmgmt\"");
    Same("... in its process", NumberIn(object, L"HostProcessIdentifier"), NumberIn(service, L"ProcessId"));
    Release(service);
    Release(object);
}

/* The provider of the drivers' classes is there once for each user. */
static void CheckPerUser(void)
{
    static FOUND found;
    WBEM_SERVICES *drivers;
    WBEM_OBJECT *object, *computer;
    BSTR user;
    if (!Same("root\\wmi", (DWORD)Connect(L"root\\wmi", &drivers), 0)) return;
    Find(drivers, L"SELECT * FROM WMIBinaryMofResource", &found);
    Forget(&found);
    Release(drivers);
    computer = FindOne(g_cimv2, L"SELECT UserName FROM Win32_ComputerSystem");
    user = TextOf(computer, L"UserName");
    object = Loaded(L"root\\wmi", L"WMIProv");
    Check(object != NULL, "one that is there for each user", 0);
    Release(object);
    object = LoadedFor(L"root\\wmi", L"WMIProv", user);              /* the system may have one, too */
    CheckNamed(object != NULL, "... for this one", user, 0);
    SysFreeString(user);
    Release(computer);
    Release(object);
}

/*---------------------------------------------------------------------------
  The methods.
---------------------------------------------------------------------------*/
static BSTR TextOfLoaded(LPCWSTR name, LPCWSTR property)
{
    WBEM_OBJECT *object = Loaded(L"root\\cimv2", name);
    BSTR text = object != NULL ? TextOf(object, property) : NULL;
    Release(object);
    return text;
}

static BSTR PathOf(LPCWSTR name) { return TextOfLoaded(name, L"__RELPATH"); }

/* The namespace as the list writes it. For Windows XP "root\cimv2" and "root\CIMV2" are two:
   Load with the other one makes a second provider beside the first, and UnLoad ends both. */
static BSTR SpaceOf(LPCWSTR name) { return TextOfLoaded(name, L"Namespace"); }

static DWORD Load(LPCWSTR namespaceName, LPCWSTR name)
{
    WBEM_OBJECT *input = MethodInput(L"Msft_Providers", L"Load");
    DWORD result;
    if (input == NULL) return WBEM_E_NOT_FOUND__;
    PutText(input, L"Namespace", namespaceName);
    PutText(input, L"Provider", name);
    result = Call(L"Msft_Providers", L"Load", input, NULL);
    Release(input);
    return result;
}

static void CheckMethodsOfPinger(void)
{
    BSTR path = PathOf(PINGER), space = SpaceOf(PINGER);
    WBEM_OBJECT *object;
    if (!Check(path != NULL && space != NULL, "the provider that pings", 0)) return;
    Same("Resume of one in use", Call(path, L"Resume", NULL, NULL), 0);
    Same("Suspend", Call(path, L"Suspend", NULL, NULL), 0);
    Same("... and it does not ping", Ping(), WBEM_E_PROVIDER_SUSPENDED_);
    object = GetOne(g_cimv2, PING_PATH);
    Check(object == NULL, "... nor give an object", 0);
    Release(object);
    Check(IsLoaded(PINGER), "... but is still there", 0);
    Same("Suspend once more", Call(path, L"Suspend", NULL, NULL), 0);
    Same("Resume", Call(path, L"Resume", NULL, NULL), 0);
    Same("... and it pings", Ping(), 1);

    Same("UnLoad", Call(path, L"UnLoad", NULL, NULL), 0);
    Check(!IsLoaded(PINGER), "... and it is gone", 0);
    Same("... and nobody pings", Ping(), WBEM_E_PROVIDER_DISABLED_);
    Check(!IsLoaded(PINGER), "... nor is it loaded for that", 0);
    Same("UnLoad of one that is gone", Call(path, L"UnLoad", NULL, NULL), WBEM_E_NOT_FOUND__);
    Same("Suspend of one that is gone", Call(path, L"Suspend", NULL, NULL), WBEM_E_NOT_FOUND__);
    Same("Load", Load(space, PINGER), 0);
    Check(IsLoaded(PINGER), "... and it is there", 0);
    Same("... with nothing asked yet", CountOf(PINGER, L"ProviderOperation_ExecQueryAsync"), 0);
    Same("... and it pings", Ping(), 1);
    Same("Load of one that is there", Load(space, PINGER), 0);
    Same("Load of nobody", Load(L"root\\cimv2", L"XPWMIC: no such provider"), WBEM_E_NOT_FOUND__);
    Same("Load of one that is not loaded", Load(L"root\\cimv2", CLOCK_PROVIDER), 0);
    Check(IsLoaded(CLOCK_PROVIDER), "... and it is there", 0);
    SysFreeString(space);
    SysFreeString(path);
}

/*---------------------------------------------------------------------------
  The events.
---------------------------------------------------------------------------*/
/* A provider whose class nobody has registered, for a class of its own. */
static const char kNobody[] =
    "#pragma namespace(\"\\\\\\\\.\\\\root\")\r\n"
    "instance of __Namespace { Name = \"XPWMICProviders\"; };\r\n"
    "#pragma namespace(\"\\\\\\\\.\\\\root\\\\XPWMICProviders\")\r\n"
    "instance of __Win32Provider as $P { Name = \"XpwmicNobody\"; CLSID = \"{4F5A2D5E-1B0C-4F3E-9C55-0E8B6B7A9C01}\"; };\r\n"
    "instance of __InstanceProviderRegistration { Provider = $P; SupportsGet = TRUE; SupportsEnumeration = TRUE; };\r\n"
    "[dynamic, provider(\"XpwmicNobody\")] class XPWMIC_Nobody { [key] string Name; };\r\n";

static BOOL CompileNobody(WBEM_SERVICES **services)
{
    static const EXWMI_GUID compilerClass = EXWMI_CLSID_MOF_COMPILER, compilerInterface = EXWMI_IID_MOF_COMPILER;
    MOF_COMPILER *compiler;
    MOF_COMPILER_STATUS status;
    HRESULT result = CoCreateInstance(&compilerClass, NULL, 1 /* CLSCTX_INPROC_SERVER */, &compilerInterface, (PVOID *)&compiler);
    *services = NULL;
    if (!Same("the class compiler", (DWORD)result, 0)) return FALSE;
    memset(&status, 0, sizeof(status));
    result = compiler->Methods->CompileBuffer(compiler, sizeof(kNobody) - 1, (BYTE *)kNobody, NULL, NULL, NULL, NULL, 0, 0, 0, &status);
    Release(compiler);
    return Same("a class whose provider there is not", (DWORD)(result != S_OK_ ? status.Result : result), 0) &&
           Same("its namespace", (DWORD)Connect(L"root\\XPWMICProviders", services), 0);
}

static void RemoveNobody(void)
{
    WBEM_SERVICES *root;
    BSTR path = SysAllocString(L"__Namespace.Name=\"XPWMICProviders\"");
    HRESULT result = Connect(L"root", &root);
    if (EXWMI_SUCCEEDED(result)) {
        result = root->Methods->DeleteInstance(root, path, 0, NULL, NULL);
        Release(root);
    }
    SysFreeString(path);
    Same("the namespace is gone", (DWORD)result, 0);
}

#define EVENT_WAIT_MS               15000
#define QUIET_MS                    2000                /* so long nothing comes */
#define ABOUT_REGISTRY              L"SELECT * FROM RegistryKeyChangeEvent WHERE Hive='HKEY_LOCAL_MACHINE' AND KeyPath='SOFTWARE'"

static BOOL HasEvent(WBEM_ENUMERATOR *events, LONG milliseconds)
{
    WBEM_OBJECT *event = NextEvent(events, milliseconds);
    Release(event);
    return event != NULL;
}

/* The next event is of this class; the caller's to release. */
static WBEM_OBJECT *Expect(WBEM_ENUMERATOR *events, LPCWSTR className, LPCWSTR namespaceName, LPCWSTR provider)
{
    WBEM_OBJECT *event = NextEvent(events, EVENT_WAIT_MS);
    if (!Check(event != NULL, "an event", 0)) return NULL;
    SamePropertyText(event, L"__CLASS", "... of the class", className);
    SamePropertyText(event, L"Namespace", "... about the namespace", namespaceName);
    SamePropertyText(event, L"Provider", "... and the provider", provider);
    Check(!HasValue(event, L"HostingSpecification") && !HasValue(event, L"HostingGroup"), "... without its host", 0);
    return event;
}

static void ExpectQuiet(WBEM_ENUMERATOR *events)
{
    WBEM_OBJECT *event = NextEvent(events, QUIET_MS);
    BSTR name = event != NULL ? TextOf(event, L"__CLASS") : NULL;
    CheckNamed(event == NULL, "nothing more", name, 0);
    SysFreeString(name);
    Release(event);
}

/* What COM knows of a provider's class: `definition` is its registration. */
static void CheckServer(WBEM_OBJECT *event, WBEM_OBJECT *definition, LPCWSTR library)
{
    BSTR classText = TextOf(definition, L"CLSID"), path = TextOf(event, L"InProcServerPath"), name = TextOf(event, L"ServerName");
    BSTR registeredFor = TextOf(event, L"Clsid");
    /* a provider in ExWrapper's host is registered under a class of ExWrapper's */
    if (IS_WINDOWS_XP()) SameText("... its class", registeredFor, classText);
    else Check(registeredFor != NULL && registeredFor[0] == '{', "... its class", 0);
    Check(NumberIn(event, L"InProcServer") != 0 && NumberIn(event, L"LocalServer") == 0, "... it is a library", 0);
    CheckNamed(Contains(path, library), "... this one", path, 0);
    CheckNamed(name != NULL && name[0] != 0, "... the class's name", name, 0);
    SysFreeString(classText);
    SysFreeString(path);
    SysFreeString(name);
    SysFreeString(registeredFor);
}

static void ExpectLoading(WBEM_ENUMERATOR *events, LPCWSTR namespaceName, LPCWSTR provider, WBEM_OBJECT *definition, LPCWSTR library)
{
    WBEM_OBJECT *event = Expect(events, L"Msft_WmiProvider_ComServerLoadOperationEvent", namespaceName, provider);
    if (event != NULL) CheckServer(event, definition, library);
    Release(event);
    Release(Expect(events, L"Msft_WmiProvider_InitializationOperationEvent", namespaceName, provider));
    event = Expect(events, L"Msft_WmiProvider_LoadOperationEvent", namespaceName, provider);
    if (event != NULL) {
        CheckServer(event, definition, library);
        Same("... for threads of any kind", NumberIn(event, L"ThreadingModel"), 1);
        Check(HasValue(event, L"Synchronisation") && NumberIn(event, L"Synchronisation") == 0, "... without COM+", 0);
    }
    Release(event);
}

/* The provider that pings is unloaded, loaded, asked and suspended. */
static void CheckEventsOfPinger(void)
{
    WBEM_ENUMERATOR *events = ListenTo(g_cimv2, L"SELECT * FROM Msft_WmiProvider_OperationEvent WHERE Provider='" PINGER L"'"), *loadings;
    WBEM_OBJECT *definition = GetOne(g_cimv2, L"__Win32Provider.Name=\"" PINGER L"\""), *event, *object;
    BSTR path = PathOf(PINGER), space = SpaceOf(PINGER), text;
    if (events == NULL || path == NULL || space == NULL) return;
    /* Windows XP's service has kept what happened since its start for its first listener. */
    if (IS_WINDOWS_XP()) while (HasEvent(events, QUIET_MS)) { }
    Same("UnLoad", Call(path, L"UnLoad", NULL, NULL), 0);
    Release(Expect(events, L"Msft_WmiProvider_UnLoadOperationEvent", L"root\\cimv2", PINGER));
    Same("Load", Load(space, PINGER), 0);
    ExpectLoading(events, L"root\\cimv2", PINGER, definition, L"wmipicmp.dll");

    Same("a query", Ping(), 1);
    event = Expect(events, L"Msft_WmiProvider_ExecQueryAsyncEvent_Pre", L"root\\cimv2", PINGER);
    SamePropertyText(event, L"QueryLanguage", "... its language", L"WQL");
    text = event != NULL ? TextOf(event, L"Query") : NULL;
    CheckNamed(Contains(text, L"Win32_PingStatus") && Contains(text, L"127.0.0.1"), "... its text", text, 0);
    SysFreeString(text);
    Check(HasValue(event, L"Flags"), "... its flags", NumberIn(event, L"Flags"));
    Release(event);
    event = Expect(events, L"Msft_WmiProvider_ExecQueryAsyncEvent_Post", L"root\\cimv2", PINGER);
    Check(HasValue(event, L"ResultCode") && NumberIn(event, L"ResultCode") == 0, "... its end", NumberIn(event, L"ResultCode"));
    Release(event);

    object = GetOne(g_cimv2, PING_PATH);
    event = Expect(events, L"Msft_WmiProvider_GetObjectAsyncEvent_Pre", L"root\\cimv2", PINGER);
    text = event != NULL ? TextOf(event, L"ObjectPath") : NULL;
    CheckNamed(Contains(text, L"Win32_PingStatus.Address=\"127.0.0.1\""), "... for this object", text, 0);
    SysFreeString(text);
    Release(event);
    event = Expect(events, L"Msft_WmiProvider_GetObjectAsyncEvent_Post", L"root\\cimv2", PINGER);
    Check(HasValue(event, L"ResultCode"), "... its end", NumberIn(event, L"ResultCode"));               /* the echo may come too late for it */
    Release(event);
    Release(object);

    Same("Suspend", Call(path, L"Suspend", NULL, NULL), 0);
    Same("a query that is refused", Ping(), WBEM_E_PROVIDER_SUSPENDED_);
    ExpectQuiet(events);
    Same("Resume", Call(path, L"Resume", NULL, NULL), 0);
    ExpectQuiet(events);
    Release(events);

    loadings = ListenTo(g_cimv2, L"SELECT * FROM Msft_WmiProvider_LoadOperationEvent");         /* one class only */
    if (loadings != NULL) {
        Same("UnLoad", Call(path, L"UnLoad", NULL, NULL), 0);
        Same("Load", Load(space, PINGER), 0);
        Same("a query", Ping(), 1);
        Release(Expect(loadings, L"Msft_WmiProvider_LoadOperationEvent", L"root\\cimv2", PINGER));
        ExpectQuiet(loadings);
        Release(loadings);
    }
    SysFreeString(space);
    SysFreeString(path);
    Release(definition);
}

/* A provider that cannot be loaded. Windows XP tries it twice, and has its own error in the
   event that COM has not found the class: that one never comes there. */
static void CheckEventsOfNobody(void)
{
    static FOUND found;
    WBEM_ENUMERATOR *events = ListenTo(g_cimv2, L"SELECT * FROM Msft_WmiProvider_OperationEvent WHERE Provider='XpwmicNobody'");
    WBEM_SERVICES *services;
    WBEM_OBJECT *event;
    DWORD failures = 0, others = 0;
    if (events == NULL || !CompileNobody(&services)) return;
    Find(services, L"SELECT * FROM XPWMIC_Nobody", &found);
    Same("asked", (DWORD)found.Result, WBEM_E_PROVIDER_LOAD_FAILURE_);
    Forget(&found);
    Release(services);
    while ((event = NextEvent(events, failures == 0 ? EVENT_WAIT_MS : QUIET_MS)) != NULL) {
        BSTR name = TextOf(event, L"__CLASS");
        if (name != NULL && lstrcmpiW(name, L"Msft_WmiProvider_LoadOperationFailureEvent") == 0) {
            failures++;
            SamePropertyText(event, L"Namespace", "it could not be loaded in", L"root\\XPWMICProviders");
            SamePropertyText(event, L"Clsid", "... its class", L"{4F5A2D5E-1B0C-4F3E-9C55-0E8B6B7A9C01}");
            SamePropertyText(event, L"ServerName", "... which has no name", L"");
            Same("... why", NumberIn(event, L"ResultCode"), REGDB_E_CLASSNOTREG_);
            Same("... no threads are known", NumberIn(event, L"ThreadingModel"), 4);
        } else if (name != NULL && lstrcmpiW(name, L"Msft_WmiProvider_ComServerLoadOperationFailureEvent") == 0) {
            Same("COM does not know it", NumberIn(event, L"ResultCode"), REGDB_E_CLASSNOTREG_);
        } else {
            others++;
        }
        SysFreeString(name);
        Release(event);
    }
    Check(failures != 0, "events of a failure", failures);
    Same("other events", others, 0);
    Release(events);
    RemoveNobody();
}

/* A provider of events: somebody listens to it, and goes. */
static void CheckEventsOfRegistry(void)
{
    static const LPCWSTR provider = L"RegistryEventProvider", space = L"root\\default";
    WBEM_ENUMERATOR *events = ListenTo(g_cimv2, L"SELECT * FROM Msft_WmiProvider_OperationEvent WHERE Provider='RegistryEventProvider'"), *keys;
    WBEM_SERVICES *services;
    WBEM_OBJECT *definition, *event;
    DWORD queryId;
    if (events == NULL || !Same("root\\default", (DWORD)Connect(space, &services), 0)) return;
    definition = GetOne(services, L"__Win32Provider.Name=\"RegistryEventProvider\"");
    keys = ListenTo(services, ABOUT_REGISTRY);
    ExpectLoading(events, space, provider, definition, L"stdprov.dll");
    event = Expect(events, L"Msft_WmiProvider_AccessCheck_Pre", space, provider);
    SamePropertyText(event, L"Query", "... may somebody ask this", ABOUT_REGISTRY);
    Release(event);
    event = Expect(events, L"Msft_WmiProvider_AccessCheck_Post", space, provider);
    if (!IS_WINDOWS_XP()) Check(HasValue(event, L"Result") && NumberIn(event, L"Result") == 0, "... yes", NumberIn(event, L"Result"));     /* it has any number there */
    Release(event);
    event = Expect(events, L"Msft_WmiProvider_NewQuery_Pre", space, provider);
    SamePropertyText(event, L"Query", "... the query", ABOUT_REGISTRY);
    SamePropertyText(event, L"QueryLanguage", "... its language", L"WQL");
    Check(HasValue(event, L"QueryId"), "... its number", NumberIn(event, L"QueryId"));
    queryId = NumberIn(event, L"QueryId");
    Release(event);
    event = Expect(events, L"Msft_WmiProvider_NewQuery_Post", space, provider);
    Same("... the same number", NumberIn(event, L"QueryId"), queryId);
    Check(HasValue(event, L"Result") && NumberIn(event, L"Result") == 0, "... taken", NumberIn(event, L"Result"));
    Release(event);
    Release(Expect(events, L"Msft_WmiProvider_ProvideEvents_Pre", space, provider));
    event = Expect(events, L"Msft_WmiProvider_ProvideEvents_Post", space, provider);
    Check(HasValue(event, L"Result") && NumberIn(event, L"Result") == 0, "... and it has begun", NumberIn(event, L"Result"));
    Release(event);
    ExpectQuiet(events);
    Release(keys);
    event = Expect(events, L"Msft_WmiProvider_CancelQuery_Pre", space, provider);
    Same("... of the query with this number", NumberIn(event, L"QueryId"), queryId);
    Release(event);
    event = Expect(events, L"Msft_WmiProvider_CancelQuery_Post", space, provider);
    Same("... done", NumberIn(event, L"Result"), 0);
    Release(event);
    Release(definition);
    Release(services);
    Release(events);
}

/* An event provider is unloaded while somebody listens, and loaded again. */
static BOOL ChangeKey(DWORD number)
{
    HKEY key;
    BOOL isChanged;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE_, L"SOFTWARE\\XPWMIC", 0, NULL, 0, KEY_ALL_ACCESS_, NULL, &key, NULL) != 0) return FALSE;
    isChanged = RegSetValueExW(key, L"Number", 0, REG_DWORD_, (const BYTE *)&number, sizeof(number)) == 0;
    RegCloseKey(key);
    return isChanged;
}

static void CheckEventProviderUnloaded(void)
{
    WBEM_SERVICES *services;
    WBEM_ENUMERATOR *keys;
    WBEM_OBJECT *object;
    BSTR path;
    DWORD number = 0;
    if (!Check(ChangeKey(number++), "a key", 0) || !Same("root\\default", (DWORD)Connect(L"root\\default", &services), 0)) return;
    keys = ListenTo(services, L"SELECT * FROM RegistryKeyChangeEvent WHERE Hive='HKEY_LOCAL_MACHINE' AND KeyPath='SOFTWARE\\\\XPWMIC'");
    ChangeKey(number++);
    Check(HasEvent(keys, EVENT_WAIT_MS), "it is changed", 0);
    while (HasEvent(keys, QUIET_MS)) { }
    object = Loaded(L"root\\default", L"RegistryEventProvider");
    path = object != NULL ? TextOf(object, L"__RELPATH") : NULL;
    if (Check(path != NULL, "who tells it", 0)) {
        Same("... has one query", NumberIn(object, L"ProviderOperation_NewQuery") - NumberIn(object, L"ProviderOperation_CancelQuery"), 1);
        Same("UnLoad", Call(path, L"UnLoad", NULL, NULL), 0);
        Release(object);
        object = Loaded(L"root\\default", L"RegistryEventProvider");
        Check(object == NULL, "... and it is gone", 0);
        Release(object);
        Same("Load", Load(L"root\\default", L"RegistryEventProvider"), 0);
        object = Loaded(L"root\\default", L"RegistryEventProvider");
        Check(object != NULL, "... and it is there", 0);
        while (HasEvent(keys, QUIET_MS)) { }
        /* Windows XP loads the provider, but nobody tells it the queries again. */
        ChangeKey(number++);
        if (IS_WINDOWS_XP()) Info("the listener goes on", HasEvent(keys, QUIET_MS));
        else Check(HasEvent(keys, EVENT_WAIT_MS), "the listener goes on", 0);
    }
    Release(object);
    SysFreeString(path);
    Release(keys);
    Release(services);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE_, L"SOFTWARE\\XPWMIC");
}

/*---------------------------------------------------------------------------
  Who may: an ordinary user can look, and change nothing ("/asuser" calls this).
---------------------------------------------------------------------------*/
void CheckProvidersAsUser(void)
{
    BSTR path;
    Release(FindOne(g_cimv2, PING));                    /* it is loaded now */
    path = PathOf(PINGER);
    Check(path != NULL, "the loaded providers are seen", 0);
    if (path == NULL) return;
    Same("... none can be suspended", Call(path, L"Suspend", NULL, NULL), WBEM_E_ACCESS_DENIED_);
    Same("... nor unloaded", Call(path, L"UnLoad", NULL, NULL), WBEM_E_ACCESS_DENIED_);
    Same("... nor loaded", Load(L"root\\cimv2", PINGER), WBEM_E_ACCESS_DENIED_);
    Same("... and it pings", Ping(), 1);
    SysFreeString(path);
}

void CheckProviders(void)
{
    g_part = "providers";
    CheckDefinitions();
    CheckPinger();
    CheckInService();
    CheckPerUser();
    g_part = "providers-methods";
    CheckMethodsOfPinger();
    g_part = "providers-events";
    CheckEventsOfPinger();
    CheckEventsOfNobody();
    CheckEventsOfRegistry();
    CheckEventProviderUnloaded();
}
