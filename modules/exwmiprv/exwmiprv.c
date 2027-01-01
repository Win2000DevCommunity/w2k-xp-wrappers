/*===========================================================================
  exwmiprv.c -- ExWmiPrv.exe, the provider host: the process in which the
                providers of Windows XP's WMI classes run on Windows 2000.

  WHY
  ---
  What a WMI class says comes from a provider, a DLL with a COM class of its
  own: wmipicmp.dll answers for Win32_PingStatus, cimwin32.dll for most of the
  Win32 classes. Windows 2000's WMI service loads its providers into its own
  process. Windows XP's providers cannot go there: they stand on Windows XP's
  version of Microsoft's provider framework, framedyn.dll, and a process of
  Windows 2000 holds one module of a name -- they and the providers written for
  Windows 2000's framedyn.dll would keep each other out.

  WHAT WINDOWS XP DOES (wmiprvse.exe 5.1.2600.5512, read with its symbols)
  ----------------------------------------------------------------------
  Its service loads no provider at all. Each runs in a provider host, so that
  an error in a provider costs one request and not the service. The host sets
  COM up for the multithreaded apartment, authentication at the level of a
  connection and dynamic cloaking, switches the cache of the predefined registry
  keys off (HKEY_CURRENT_USER is another user's with every request), and ends
  two minutes after its last provider is gone, or with the service.

  HOW IT IS DONE HERE
  -------------------
  Windows 2000's service can use a provider in another process, though none of
  its own is one: it asks COM for the provider's class with CLSCTX_INPROC_-
  SERVER, CLSCTX_LOCAL_SERVER and CLSCTX_REMOTE_SERVER together, gives each call
  the identity and the privileges of the program that asks (dynamic cloaking), and
  when the other process is gone makes the provider anew and repeats the request.
  So each of Windows XP's providers is registered in WMI under a class whose
  local server is this program; its class factory loads the DLL -- with the DLL's
  own folder first in the search order, where Windows XP's framedyn.dll is --
  and hands the service the object of the provider's own class, in the frame
  exwmiprv_provider.c describes.

  WHICH PROVIDERS
  ---------------
  HKEY_LOCAL_MACHINE\SOFTWARE\ExWrapper\WmiProviders has one key for each, named
  after the class the service asks for ("{...}"), with two values or three:
      Module      REG_SZ or REG_EXPAND_SZ   the provider's DLL; a provider without
                                            it is this program's own
                                            (exwmiprv_drivers.c)
      Provider    REG_SZ                    the provider's own class in it
      HostingModel  REG_SZ                  "WmiCore": Windows XP runs it in WMI's service
                                            itself (exwmiprv_insidewmi.c)
  The installer writes them and the classes' registrations (exwrapsetup.c).

  WHO MAY ASK
  -----------
  The class factories make providers for the system and for administrators only:
  the WMI service runs as the system, and whom it lets ask what is its own
  affair. Without this any program could reach a provider past the service.

  COMMAND LINE
  ------------
      -Embedding      COM's: have the host started, on the user's desktop (so it is
                      without a switch, too; exwmiprv_desktop.c)
      /serve ...      be the host
      /register       put the providers' classes into WMI's database
      /unregister     take them out again (both: exwmiprv_register.c)
      /revive         after a host was ended: have the WMI service load its event
                      providers again (exwmiprv_revive.c)
===========================================================================*/
#include "exwmiprv.h"
#include "../exwbem/exwbem_wider.h"
#include "exwmihostnote.h"

#define COINIT_MULTITHREADED_           0x0u
#define RPC_C_AUTHN_LEVEL_CONNECT_      2u
#define RPC_C_IMP_LEVEL_IMPERSONATE_    3u
#define EOAC_DYNAMIC_CLOAKING_          0x40u
#define CLSCTX_LOCAL_SERVER_            0x4u
#define REGCLS_MULTIPLEUSE_             1u
#define REGCLS_SUSPENDED_               4u

#define KEY_READ_                       0x00020019UL
#define KEY_SET_VALUE_                  0x0002UL
#define REG_OPTION_VOLATILE_            1u
#define REG_CREATED_NEW_KEY_            1u
#define REG_BINARY_                     3u
#define REG_SZ_                         1u
#define REG_EXPAND_SZ_                  2u
#define LOAD_WITH_ALTERED_SEARCH_PATH_  0x00000008UL
#define SEM_NO_MESSAGE_BOXES            0x8003u         /* critical errors, faults, "file not found" */
#define SECURITY_LOCAL_SYSTEM_RID_      18u
#define SECURITY_BUILTIN_DOMAIN_RID_    32u
#define DOMAIN_ALIAS_RID_ADMINS_        544u

__declspec(dllimport) void    WINAPI ExitProcess(UINT exitCode);
__declspec(dllimport) LPWSTR  WINAPI GetCommandLineW(void);
__declspec(dllimport) void    WINAPI Sleep(DWORD milliseconds);
__declspec(dllimport) DWORD   WINAPI WaitForSingleObject(HANDLE object, DWORD milliseconds);
__declspec(dllimport) UINT    WINAPI SetErrorMode(UINT mode);
__declspec(dllimport) HANDLE  WINAPI GetCurrentProcess(void);
__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) BOOL    WINAPI GetProcessTimes(HANDLE process, FILETIME *created, FILETIME *ended, FILETIME *kernel, FILETIME *user);
__declspec(dllimport) BOOL    WINAPI SetProcessShutdownParameters(DWORD level, DWORD flags);
__declspec(dllimport) BOOL    WINAPI TerminateProcess(HANDLE process, UINT exitCode);
typedef struct { DWORD Code, Flags; } EXCEPTION_RECORD_;                /* the beginning is enough */
typedef struct { EXCEPTION_RECORD_ *Record; PVOID Context; } EXCEPTION_;
typedef LONG (WINAPI *EXCEPTION_FILTER)(EXCEPTION_ *exception);
__declspec(dllimport) EXCEPTION_FILTER WINAPI SetUnhandledExceptionFilter(EXCEPTION_FILTER filter);
__declspec(dllimport) HMODULE WINAPI LoadLibraryExW(LPCWSTR fileName, HANDLE file, DWORD flags);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) DWORD   WINAPI ExpandEnvironmentStringsW(LPCWSTR source, LPWSTR target, DWORD characters);
__declspec(dllimport) LONG    WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subKey, DWORD options, DWORD access, HKEY *opened);
__declspec(dllimport) LONG    WINAPI RegCreateKeyExW(HKEY key, LPCWSTR subKey, DWORD reserved, LPWSTR className, DWORD options,
                                                     DWORD access, PVOID security, HKEY *opened, PDWORD disposition);
__declspec(dllimport) LONG    WINAPI RegDeleteKeyW(HKEY key, LPCWSTR subKey);
__declspec(dllimport) LONG    WINAPI RegSetValueExW(HKEY key, LPCWSTR name, DWORD reserved, DWORD type, const BYTE *data,
                                                    DWORD bytes);
__declspec(dllimport) LONG    WINAPI RegEnumKeyExW(HKEY key, DWORD index, LPWSTR name, PDWORD nameLength, PDWORD reserved,
                                                   LPWSTR className, PDWORD classLength, PVOID lastWrite);
__declspec(dllimport) LONG    WINAPI RegQueryValueExW(HKEY key, LPCWSTR name, PDWORD reserved, PDWORD type, BYTE *data,
                                                      PDWORD bytes);
__declspec(dllimport) LONG    WINAPI RegCloseKey(HKEY key);
__declspec(dllimport) LONG    WINAPI RegDisablePredefinedCache(void);
__declspec(dllimport) BOOL    WINAPI CheckTokenMembership(HANDLE token, PVOID sid, BOOL *isMember);
__declspec(dllimport) BOOL    WINAPI AllocateAndInitializeSid(PVOID authority, BYTE count, DWORD first, DWORD second, DWORD third,
                                                              DWORD fourth, DWORD fifth, DWORD sixth, DWORD seventh, DWORD eighth,
                                                              PVOID *sid);
__declspec(dllimport) PVOID   WINAPI FreeSid(PVOID sid);
__declspec(dllimport) HRESULT WINAPI CoInitializeEx(PVOID reserved, DWORD model);
__declspec(dllimport) void    WINAPI CoUninitialize(void);
__declspec(dllimport) HRESULT WINAPI CoInitializeSecurity(PVOID descriptor, LONG serviceCount, PVOID services, PVOID reserved,
                                                          DWORD authenticationLevel, DWORD impersonationLevel, PVOID identities,
                                                          DWORD capabilities, PVOID reserved2);
__declspec(dllimport) HRESULT WINAPI CoRegisterClassObject(const EXWMI_GUID *classId, PVOID object, DWORD context, DWORD flags,
                                                           PDWORD registration);
__declspec(dllimport) HRESULT WINAPI CoRevokeClassObject(DWORD registration);
__declspec(dllimport) HRESULT WINAPI CoResumeClassObjects(void);
__declspec(dllimport) HRESULT WINAPI CoSuspendClassObjects(void);
__declspec(dllimport) HRESULT WINAPI CoImpersonateClient(void);
__declspec(dllimport) HRESULT WINAPI CoRevertToSelf(void);
__declspec(dllimport) HRESULT WINAPI CLSIDFromString(LPCWSTR text, EXWMI_GUID *classId);

const EXWMI_GUID        kIidUnknown =      EXWMI_IID_UNKNOWN;
const WCHAR             g_providersKey[] = L"SOFTWARE\\ExWrapper\\WmiProviders";
static const EXWMI_GUID kIidClassFactory = EXWMI_IID_CLASS_FACTORY;

typedef HRESULT (WINAPI *DLL_GET_CLASS_OBJECT)(const EXWMI_GUID *classId, const EXWMI_GUID *interfaceId, PVOID *object);
typedef HRESULT (WINAPI *DLL_CAN_UNLOAD_NOW)(void);

/*---------------------------------------------------------------------------
  The providers.
---------------------------------------------------------------------------*/
#define PROVIDERS_AT_MOST               64
#define PATH_CHARACTERS                 520
#define CLASS_TEXT_CHARACTERS           64      /* "{...}" is 38 */

typedef struct _PROVIDER {
    COM_CLASS_FACTORY    Factory;               /* this program's, for the class the service asks for */
    EXWMI_GUID           AskedClass, OwnClass;
    WCHAR                ModulePath[PATH_CHARACTERS];
    BOOL                 IsInsideWmi;           /* on Windows XP it runs in WMI's service              */
    DWORD                Registration;          /* CoRegisterClassObject's cookie                      */
    DLL_GET_CLASS_OBJECT GetClassObject;        /* a DLL's: NULL until the first request               */
    DLL_CAN_UNLOAD_NOW   CanUnloadNow;
} PROVIDER;
static PROVIDER      g_providers[PROVIDERS_AT_MOST];
static DWORD         g_providerCount;
static CRITICAL_SECTION_ g_loading;             /* one DLL is loaded at a time                         */
static LONG volatile g_serverLocks;             /* IClassFactory::LockServer, and requests under way   */
static LONG volatile g_requests;                /* how many there have been                            */

/* The DLL, loaded at the first request for its provider. */
static HRESULT LoadProvider(PROVIDER *provider)
{
    HRESULT result = S_OK_;
    HMODULE module;
    EnterCriticalSection(g_loading);
    if (provider->GetClassObject == NULL) {
        module = LoadLibraryExW(provider->ModulePath, NULL, LOAD_WITH_ALTERED_SEARCH_PATH_);
        if (module == NULL) {
            result = HRESULT_OF_ERROR(GetLastError());
        } else {
            PrepareLibrary(module, provider->IsInsideWmi ? LIBRARY_INSIDE_WMI : LIBRARY_OF_A_PROVIDER);
            provider->CanUnloadNow = (DLL_CAN_UNLOAD_NOW)GetProcAddress(module, "DllCanUnloadNow");
            provider->GetClassObject = (DLL_GET_CLASS_OBJECT)GetProcAddress(module, "DllGetClassObject");
            if (provider->GetClassObject == NULL) result = CLASS_E_CLASSNOTAVAILABLE_;
        }
    }
    LeaveCriticalSection(g_loading);
    return result;
}

/* A new object of a provider's own class. */
static HRESULT MakeFrom(PROVIDER *provider, const EXWMI_GUID *interfaceId, PVOID *object)
{
    COM_CLASS_FACTORY *factory;
    HRESULT result = LoadProvider(provider);
    if (EXWMI_FAILED(result)) return result;
    result = provider->GetClassObject(&provider->OwnClass, &kIidClassFactory, (PVOID *)&factory);
    if (EXWMI_FAILED(result)) return result;
    result = factory->Methods->CreateInstance(factory, NULL, interfaceId, object);
    factory->Methods->Release(factory);
    return result;
}

HRESULT MakeProviderHere(const EXWMI_GUID *classId, const EXWMI_GUID *interfaceId, PVOID *object)
{
    DWORD index;
    for (index = 0; index < g_providerCount; index++)
        if (g_providers[index].ModulePath[0] != 0 && ExWmiSameGuid(classId, &g_providers[index].AskedClass))
            return MakeFrom(&g_providers[index], interfaceId, object);
    return REGDB_E_CLASSNOTREG_;
}

/* Whether the caller of the call under way is the system or an administrator. */
static BOOL CallerMayAsk(void)
{
    BYTE ntAuthority[6] = { 0, 0, 0, 0, 0, 5 };
    PVOID system = NULL, administrators = NULL;
    HANDLE token = NULL;
    BOOL isMember = FALSE;

    if (EXWMI_FAILED(CoImpersonateClient())) return FALSE;
    if (AllocateAndInitializeSid(ntAuthority, 1, SECURITY_LOCAL_SYSTEM_RID_, 0, 0, 0, 0, 0, 0, 0, &system) &&
        AllocateAndInitializeSid(ntAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID_, DOMAIN_ALIAS_RID_ADMINS_, 0, 0, 0, 0, 0, 0,
                                 &administrators) &&
        OpenThreadToken(GetCurrentThread(), TOKEN_QUERY_, TRUE, &token)) {
        if (!CheckTokenMembership(token, system, &isMember)) isMember = FALSE;
        if (!isMember && !CheckTokenMembership(token, administrators, &isMember)) isMember = FALSE;
        CloseHandle(token);
    }
    CoRevertToSelf();
    if (system != NULL) FreeSid(system);
    if (administrators != NULL) FreeSid(administrators);
    return isMember;
}

/*---------------------------------------------------------------------------
  The class factories.
---------------------------------------------------------------------------*/
static HRESULT WINAPI FactoryQueryInterface(COM_CLASS_FACTORY *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    if (ExWmiSameGuid(interfaceId, &kIidUnknown) || ExWmiSameGuid(interfaceId, &kIidClassFactory)) {
        *object = self;
        return S_OK_;
    }
    *object = NULL;
    return E_NOINTERFACE_;
}

/* The factories live as long as the program. */
static ULONG WINAPI FactoryAddRef(COM_CLASS_FACTORY *self) { (void)self; return 2; }
static ULONG WINAPI FactoryRelease(COM_CLASS_FACTORY *self) { (void)self; return 1; }

static HRESULT WINAPI FactoryCreateInstance(COM_CLASS_FACTORY *self, COM_UNKNOWN *outer, const EXWMI_GUID *interfaceId, PVOID *object)
{
    COM_UNKNOWN *made = NULL, *given = NULL;
    HRESULT result;

    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (outer != NULL) return CLASS_E_NOAGGREGATION_;
    if (!CallerMayAsk()) return E_ACCESSDENIED_;
    InterlockedIncrement(&g_serverLocks);               /* the program stays until the provider counts itself */
    InterlockedIncrement(&g_requests);
    result = MakeFrom((PROVIDER *)self, &kIidUnknown, (PVOID *)&made);
    if (!EXWMI_FAILED(result)) {
        result = WrapProvider(made, &kIidUnknown, (PVOID *)&given);
        made->Methods->Release(made);
    }
    if (!EXWMI_FAILED(result)) {
        ((HOSTED_PROVIDER *)given)->IsInsideWmi = ((PROVIDER *)self)->IsInsideWmi;
        RememberGiven((HOSTED_PROVIDER *)given);
        result = given->Methods->QueryInterface(given, interfaceId, object);
        given->Methods->Release(given);
    }
    InterlockedDecrement(&g_serverLocks);
    return result;
}

static HRESULT WINAPI FactoryLockServer(COM_CLASS_FACTORY *self, BOOL lock)
{
    (void)self;
    if (lock) InterlockedIncrement(&g_serverLocks);
    else InterlockedDecrement(&g_serverLocks);
    return S_OK_;
}

static const COM_CLASS_FACTORY_METHODS g_factoryMethods = {
    FactoryQueryInterface, FactoryAddRef, FactoryRelease, FactoryCreateInstance, FactoryLockServer
};

/*---------------------------------------------------------------------------
  The list of providers.
---------------------------------------------------------------------------*/
/* A text value of `key`, with a NUL at its end; environment variables are put
   in when it is of the kind that has them. */
static BOOL ReadText(HKEY key, LPCWSTR name, WCHAR *text, DWORD characters)
{
    WCHAR stored[PATH_CHARACTERS];
    DWORD type = 0, bytes = sizeof(stored) - sizeof(WCHAR), length;
    if (RegQueryValueExW(key, name, NULL, &type, (BYTE *)stored, &bytes) != 0 || (type != REG_SZ_ && type != REG_EXPAND_SZ_)) return FALSE;
    stored[bytes / sizeof(WCHAR)] = 0;
    if (type == REG_EXPAND_SZ_) {
        length = ExpandEnvironmentStringsW(stored, text, characters);
        return length > 1 && length <= characters;
    }
    for (length = 0; stored[length] != 0; length++) {
        if (length + 1 >= characters) return FALSE;
        text[length] = stored[length];
    }
    text[length] = 0;
    return length != 0;
}

static void ReadProviders(void)
{
    WCHAR askedClass[CLASS_TEXT_CHARACTERS], ownClass[CLASS_TEXT_CHARACTERS], hostingModel[CLASS_TEXT_CHARACTERS];
    HKEY list, entry;
    DWORD index, length;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, g_providersKey, 0, KEY_READ_, &list) != 0) return;
    for (index = 0; g_providerCount < PROVIDERS_AT_MOST; index++) {
        PROVIDER *provider = &g_providers[g_providerCount];
        length = CLASS_TEXT_CHARACTERS;
        if (RegEnumKeyExW(list, index, askedClass, &length, NULL, NULL, NULL, NULL) != 0) break;
        if (RegOpenKeyExW(list, askedClass, 0, KEY_READ_, &entry) != 0) continue;
        provider->GetClassObject = ReadText(entry, L"Module", provider->ModulePath, PATH_CHARACTERS) ? NULL : GetOwnProviderClass;
        provider->IsInsideWmi = ReadText(entry, L"HostingModel", hostingModel, CLASS_TEXT_CHARACTERS) && ExWmiSameName(hostingModel, L"WmiCore");
        if (ReadText(entry, L"Provider", ownClass, CLASS_TEXT_CHARACTERS) &&
            !EXWMI_FAILED(CLSIDFromString(askedClass, &provider->AskedClass)) &&
            !EXWMI_FAILED(CLSIDFromString(ownClass, &provider->OwnClass))) {
            provider->Factory.Methods = &g_factoryMethods;
            g_providerCount++;
        }
        RegCloseKey(entry);
    }
    RegCloseKey(list);
}

/*---------------------------------------------------------------------------
  The program.
---------------------------------------------------------------------------*/
#define LOOK_INTERVAL_MS                10000u
#define QUIET_LOOKS_BEFORE_THE_END      12u         /* two minutes, as Windows XP's host */
#define WAIT_OBJECT_0_                  0u

static BOOL IsInUse(void)
{
    DWORD index;
    if (g_serverLocks != 0 || g_providersAlive != 0) return TRUE;
    /* what a provider has handed out besides itself */
    for (index = 0; index < g_providerCount; index++)
        if (g_providers[index].CanUnloadNow != NULL && g_providers[index].CanUnloadNow() == S_FALSE_) return TRUE;
    return FALSE;
}

/*---------------------------------------------------------------------------
  The note (include/exwmihostnote.h). A host that ends because nobody asks has no
  provider left in use, and the service no query with any. One that something else has
  ended may leave programs that listen for events: ExWrapper's service sees that by
  the note (exsvchost_wmihost.c) and has the WMI service tell all queries anew. A host
  that begins before that finds the note and knows that there may be queries it has
  not been told of (exwmiprv_events.c), until ExWrapper's service has seen to it.
---------------------------------------------------------------------------*/
static EXWMI_HOST_NOTE g_note;                      /* this host's */

static BOOL ReadNote(HKEY key, EXWMI_HOST_NOTE *note)
{
    DWORD type = 0, bytes = sizeof(*note);
    return RegQueryValueExW(key, EXWMI_HOST_NOTE_VALUE, NULL, &type, (BYTE *)note, &bytes) == 0 && type == REG_BINARY_ &&
           bytes == sizeof(*note);
}

static void NoteStart(void)
{
    FILETIME created = { 0, 0 }, unused;
    DWORD disposition = 0;
    HKEY key;
    LONG error = RegCreateKeyExW(HKEY_LOCAL_MACHINE_, EXWMI_HOST_NOTE_KEY, 0, NULL, REG_OPTION_VOLATILE_, KEY_READ_ | KEY_SET_VALUE_, NULL,
                                 &key, &disposition);
    GetProcessTimes(GetCurrentProcess(), &created, &unused, &unused, &unused);
    g_note.ProcessId = GetCurrentProcessId();
    g_note.StartedLow = created.dwLowDateTime;
    g_note.StartedHigh = created.dwHighDateTime;
    g_note.MissesQueries = error != 0 || disposition != REG_CREATED_NEW_KEY_;
    g_formerQueriesMayExist = g_note.MissesQueries != 0;
    if (error != 0) return;
    RegSetValueExW(key, EXWMI_HOST_NOTE_VALUE, 0, REG_BINARY_, (const BYTE *)&g_note, sizeof(g_note));
    RegCloseKey(key);
}

/* Now and then, while queries may be missing: whether they have been told. */
static void LookAtNote(void)
{
    EXWMI_HOST_NOTE note;
    HKEY key;
    if (!g_formerQueriesMayExist || RegOpenKeyExW(HKEY_LOCAL_MACHINE_, EXWMI_HOST_NOTE_KEY, 0, KEY_READ_, &key) != 0) return;
    if (ReadNote(key, &note) && ExIsSameWmiHost(&note, &g_note) && note.MissesQueries == 0) {
        g_formerQueriesMayExist = FALSE;
        TellProgramsAnew();
    }
    RegCloseKey(key);
}

/* Another host may have begun already and made the note its own. */
static void NoteEnd(void)
{
    EXWMI_HOST_NOTE note;
    HKEY key;
    BOOL isOurs;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, EXWMI_HOST_NOTE_KEY, 0, KEY_READ_, &key) != 0) return;
    isOurs = ReadNote(key, &note) && ExIsSameWmiHost(&note, &g_note);
    RegCloseKey(key);
    if (isOurs) RegDeleteKeyW(HKEY_LOCAL_MACHINE_, EXWMI_HOST_NOTE_KEY);
}

/* TRUE: no provider has been in use for two minutes. FALSE: the WMI service has ended. */
static BOOL WaitUntilNobodyAsks(void)
{
    HANDLE service = ProcessOfTheService();
    DWORD quietLooks = 0;
    LONG requestsSeen = 0;
    for (;;) {
        if (service != NULL) {
            if (WaitForSingleObject(service, LOOK_INTERVAL_MS) == WAIT_OBJECT_0_) return FALSE;
        } else {                                    /* another program has asked: the service may come yet */
            Sleep(LOOK_INTERVAL_MS);
            service = ProcessOfTheService();
        }
        LookAtNote();
        if (IsInUse() || g_requests != requestsSeen) {
            requestsSeen = g_requests;
            quietLooks = 0;
            continue;
        }
        if (++quietLooks < QUIET_LOOKS_BEFORE_THE_END) continue;
        /* From here on COM starts another host for whoever asks; a request
           that has come in at the last moment is still served. */
        CoSuspendClassObjects();
        if (!IsInUse() && g_requests == requestsSeen) return TRUE;
        CoResumeClassObjects();
        quietLooks = 0;
    }
}

/* When Windows shuts down the services are told first (services.exe has the level 1E0h):
   ExWrapper's shall not take the end of this process for an accident. */
#define SHUTDOWN_LEVEL_BEHIND_SERVICES  0x180u

/* The host: every provider's class offered until nobody has asked for long, or the
   service has ended. */
static HRESULT ServeProviders(void)
{
    HRESULT result = S_OK_;
    BOOL isServiceThere = TRUE;
    DWORD index, registered = 0;

    SetProcessShutdownParameters(SHUTDOWN_LEVEL_BEHIND_SERVICES, 0);
    NoteStart();
    PrepareGivenProviders();
    PrepareToTeachObjects();
    PrepareFilterProxies();
    PrepareDecoupledProviders();
    ExwbemPrepareEventClasses();
    ReadProviders();
    for (index = 0; index < g_providerCount; index++) {
        PROVIDER *provider = &g_providers[index];
        if (!EXWMI_FAILED(CoRegisterClassObject(&provider->AskedClass, &provider->Factory, CLSCTX_LOCAL_SERVER_,
                                                REGCLS_MULTIPLEUSE_ | REGCLS_SUSPENDED_, &provider->Registration)))
            registered++;
    }
    LeaveTheService();
    if (registered != 0) {
        result = CoResumeClassObjects();
        TellTheStarter();
        if (!EXWMI_FAILED(result)) isServiceThere = WaitUntilNobodyAsks();
    }
    for (index = 0; index < g_providerCount; index++)
        if (g_providers[index].Registration != 0) CoRevokeClassObject(g_providers[index].Registration);
    if (isServiceThere || !HasNextServiceAsked()) NoteEnd();
    if (!isServiceThere) TakeProvidersBack();
    return result;
}

/* What stands on the command line behind `word`, when that is its first
   argument; NULL when it is not. */
static LPCWSTR Behind(LPCWSTR word)
{
    WCHAR argument[16];
    LPCWSTR text = GetCommandLineW();
    BOOL isQuoted = *text == '"';
    DWORD length = 0;

    if (isQuoted) text++;
    while (*text != 0 && (isQuoted ? *text != '"' : *text != ' ')) text++;
    if (*text == '"') text++;
    while (*text == ' ') text++;
    while (*text != 0 && *text != ' ' && length < sizeof(argument) / sizeof(argument[0]) - 1) argument[length++] = *text++;
    argument[length] = 0;
    if (!ExWmiSameName(argument, word)) return NULL;
    while (*text == ' ') text++;
    return text;
}

/* An error of a provider ends the host, and without a message: the host runs on
   the user's desktop, where nobody would know what it is about. The service makes
   the provider anew in the next host. (The error mode alone does not do: it is
   the whole process's, and providers change it.) */
static LONG WINAPI EndWithoutMessage(EXCEPTION_ *exception)
{
    TerminateProcess(GetCurrentProcess(), exception->Record->Code);
    return 1;                                       /* EXCEPTION_EXECUTE_HANDLER */
}

void __stdcall start(void)
{
    BOOL isToRegister = Behind(L"/register") != NULL, isToUnregister = Behind(L"/unregister") != NULL, isToRevive = Behind(L"/revive") != NULL;
    LPCWSTR fromTheStarter = Behind(SERVE_SWITCH);
    HRESULT result;

    SetErrorMode(SEM_NO_MESSAGE_BOXES);
    SetUnhandledExceptionFilter(EndWithoutMessage);
    if (fromTheStarter != NULL) MeetTheService(fromTheStarter);
    else if (!isToRegister && !isToUnregister && !isToRevive && StartHost()) ExitProcess(0);

    RegDisablePredefinedCache();
    InitializeCriticalSection(g_loading);
    result = CoInitializeEx(NULL, COINIT_MULTITHREADED_);
    if (EXWMI_FAILED(result)) ExitProcess((UINT)result);
    result = CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_CONNECT_, RPC_C_IMP_LEVEL_IMPERSONATE_, NULL,
                                  EOAC_DYNAMIC_CLOAKING_, NULL);
    if (EXWMI_FAILED(result)) ExitProcess((UINT)result);
    result = isToRegister ? RegisterClasses() : isToUnregister ? UnregisterClasses() : isToRevive ? ReviveEventProviders() : ServeProviders();
    CoUninitialize();
    /* Not ExitProcess: it has every DLL clean up, in the reverse order of their
       loading. The library of WMI's objects came last and would be the first to go,
       and Windows XP's provider framework then releases the objects it still holds
       -- memory that is gone. The system takes back what a process has anyway. */
    TerminateProcess(GetCurrentProcess(), EXWMI_FAILED(result) ? (UINT)result : 0);
}
