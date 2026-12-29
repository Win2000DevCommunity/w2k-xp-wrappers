/*===========================================================================
  exwbem_aboutproviders.c -- Windows XP's WMI classes about the providers the service has
                             loaded (root\cimv2, modules/exwmiprv/xpproviders.mof), and the
                             provider that answers for them, "Msft_ProviderSubSystem".

      Msft_Providers                each loaded provider: its namespace and name, the user and
                                    the language it is loaded for (when it asks for that), how
                                    and in which process it runs, and how many requests of each
                                    kind it has got; Suspend, Resume, UnLoad and Load
      Msft_WmiProvider_Counters     the requests to all providers since the service has begun
      MSFT_WmiSelfEvent             the events (exwbem_selfevents.c)

  The provider runs in the service's process, as Windows XP's does: what it tells is there
  (exwbem_loaded.c). Its frame is the one of the provider host's own providers
  (modules/exwmiprv/exwmiprv_own.c).

  WHAT IS ONE ON WINDOWS XP AND TWO HERE
  A provider that answers requests and gives events, too, is loaded twice by Windows 2000's
  service: once by each of its two parts. It is one object of Msft_Providers all the same,
  with the requests of both, and a method goes to both.

  HOW A PROVIDER RUNS (HostingSpecification, HostingGroup) is what its registration says on
  Windows XP (HostingModel). Here it is what it is: in the service, in ExWrapper's provider
  host, which has Windows XP's providers, in a process of its own, or in the programs that
  have registered it.
===========================================================================*/
#include "exwbem_providers.h"
#include "exwmiclient.h"
#include "exwmidecoupled.h"

__declspec(dllimport) DWORD   WINAPI GetCurrentProcessId(void);
__declspec(dllimport) PVOID   WINAPI GlobalLock(HANDLE memory);
__declspec(dllimport) BOOL    WINAPI GlobalUnlock(HANDLE memory);
__declspec(dllimport) HRESULT WINAPI CoImpersonateClient(void);
__declspec(dllimport) HRESULT WINAPI CoRevertToSelf(void);
__declspec(dllimport) INT     WINAPI StringFromGUID2(const EXWMI_GUID *guid, LPWSTR text, INT characters);
__declspec(dllimport) HRESULT WINAPI CreateStreamOnHGlobal(HANDLE memory, BOOL isFreedWithStream, PVOID *stream);
__declspec(dllimport) HRESULT WINAPI GetHGlobalFromStream(PVOID stream, HANDLE *memory);
__declspec(dllimport) HRESULT WINAPI CoMarshalInterface(PVOID stream, const EXWMI_GUID *interfaceId, PVOID object, DWORD where, PVOID unused,
                                                        DWORD how);
__declspec(dllimport) HRESULT WINAPI CoReleaseMarshalData(PVOID stream);
__declspec(dllimport) BOOL    WINAPI AllocateAndInitializeSid(PVOID authority, BYTE count, DWORD first, DWORD second, DWORD, DWORD, DWORD, DWORD,
                                                              DWORD, DWORD, PVOID *sid);
__declspec(dllimport) PVOID   WINAPI FreeSid(PVOID sid);
__declspec(dllimport) BOOL    WINAPI CheckTokenMembership(HANDLE token, PVOID sid, BOOL *isMember);

#define SECURITY_BUILTIN_DOMAIN_RID_    0x20u
#define DOMAIN_ALIAS_RID_ADMINS_        0x220u
#define WBEM_E_ACCESS_DENIED_           ((HRESULT)0x80041003L)
#define WBEM_E_INVALID_METHOD_          ((HRESULT)0x8004102DL)

#define LOADED_AT_MOST                  512u
#define GUID_CHARACTERS                 40

static const WCHAR kProvidersClass[] = L"Msft_Providers";
static const WCHAR kCountersClass[] =  L"Msft_WmiProvider_Counters";

/* ProviderOperation_...: as REQUEST_KIND has them. */
static const LPCWSTR kCounters[REQUEST_KINDS] = {
    L"GetObjectAsync", L"PutClassAsync", L"DeleteClassAsync", L"CreateClassEnumAsync", L"PutInstanceAsync", L"DeleteInstanceAsync",
    L"CreateInstanceEnumAsync", L"ExecQueryAsync", L"ExecMethodAsync", L"QueryInstances", L"CreateRefresher", L"CreateRefreshableObject",
    L"StopRefreshing", L"CreateRefreshableEnum", L"GetObjects", L"GetProperty", L"PutProperty", L"ProvideEvents", L"NewQuery",
    L"CancelQuery", L"AccessCheck", L"SetRegistrationObject", L"FindConsumer",
};
static const WCHAR kCounterPrefix[] = L"ProviderOperation_";
static const WCHAR kNeverAsked[] =    L"ValidateSubscription";          /* by Windows 2000's service */

/*---------------------------------------------------------------------------
  How a provider runs.
---------------------------------------------------------------------------*/
static const WCHAR kHostsGroup[] = L"DefaultLocalSystemHost";

static BSTR ReadValue(LPCWSTR keyName, LPCWSTR valueName)
{
    WCHAR text[MAX_PATH + 1];
    HKEY key;
    BSTR value = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, keyName, 0, KEY_QUERY_VALUE_, &key) != 0) return NULL;
    if (ExwbemReadString(key, valueName, text)) value = SysAllocString(text);
    RegCloseKey(key);
    return value;
}

static BOOL IsKeyThere(LPCWSTR keyName)
{
    HKEY key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_, keyName, 0, KEY_QUERY_VALUE_, &key) != 0) return FALSE;
    RegCloseKey(key);
    return TRUE;
}

static DWORD ThreadingModelOf(LPCWSTR name)
{
    static const LPCWSTR kModels[] = { L"Apartment", L"Both", L"Free", L"Neutral" };
    DWORD index = 0;
    while (name != NULL && index < sizeof(kModels) / sizeof(kModels[0]) && !ExWmiSameName(name, kModels[index])) index++;
    return name != NULL ? index : sizeof(kModels) / sizeof(kModels[0]);
}

void ExwbemFindServer(const EXWMI_GUID *classId, SERVER *server)
{
    static const EXWMI_GUID decoupled = EXWMI_CLSID_DECOUPLED_PROVIDER;
    static const EXWMI_GUID withoutCom = { 0x29F06F0C, 0xFB7F, 0x44A5, { 0x83, 0xCD, 0xD4, 0x17, 0x05, 0xD5, 0xC5, 0x25 } };
    WCHAR classText[GUID_CHARACTERS], key[MAX_PATH + 1];
    BSTR model;
    classText[0] = 0;
    StringFromGUID2(classId, classText, GUID_CHARACTERS);
    server->ClassText = SysAllocString(classText);
    server->Name = ReadValue(ExwbemJoin(key, L"SOFTWARE\\Classes\\CLSID\\", classText, L""), NULL);
    server->Program = NULL;
    server->ThreadingModel = ThreadingModelOf(NULL);
    if (IsKeyThere(ExwbemJoin(key, L"SOFTWARE\\ExWrapper\\WmiProviders\\", classText, L""))) {
        server->Hosting = ExWmiSameGuid(classId, &decoupled) ? IN_PROGRAMS : ExWmiSameGuid(classId, &withoutCom) ? IN_PROGRAMS_WITHOUT_COM : IN_THE_HOST;
        server->Module = ReadValue(key, L"Module");
        server->ThreadingModel = ThreadingModelOf(L"Both");             /* the host's threads are COM's */
        return;
    }
    ExwbemJoin(key, L"SOFTWARE\\Classes\\CLSID\\", classText, L"\\InprocServer32");
    server->Module = ReadValue(key, NULL);
    if (server->Module != NULL) {
        server->Hosting = IN_THE_SERVICE;
        model = ReadValue(key, L"ThreadingModel");
        server->ThreadingModel = ThreadingModelOf(model != NULL ? model : L"Apartment");
        SysFreeString(model);
        return;
    }
    server->Hosting = IN_ITS_OWN_PROCESS;
    server->Program = ReadValue(ExwbemJoin(key, L"SOFTWARE\\Classes\\CLSID\\", classText, L"\\LocalServer32"), NULL);
}

void ExwbemForgetServer(SERVER *server)
{
    SysFreeString(server->ClassText);
    SysFreeString(server->Name);
    SysFreeString(server->Module);
    SysFreeString(server->Program);
}

/* The process an object is in. For one in another process COM's reference to it says so: the
   interface's identifier (IPID) has the number behind its first four bytes. 0: not known. */
static DWORD ProcessOf(COM_UNKNOWN *object)
{
    static const EXWMI_GUID clientSecurity = { 0x0000013D, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    enum { REFERENCE_SIGNATURE = 0x574F454D, REFERENCE_STANDARD = 1, KIND_PLACE = 1, PROCESS_PLACE = 13 };      /* in DWORDs: OBJREF */
    COM_UNKNOWN *stream = NULL, *security;
    HANDLE memory;
    const DWORD *reference;
    DWORD process = 0;
    if (EXWMI_FAILED(object->Methods->QueryInterface(object, &clientSecurity, (PVOID *)&security))) return GetCurrentProcessId();
    security->Methods->Release(security);               /* only COM's proxies have it */
    if (EXWMI_FAILED(CreateStreamOnHGlobal(NULL, TRUE, (PVOID *)&stream))) return 0;
    if (EXWMI_SUCCEEDED(CoMarshalInterface(stream, &kIidUnknown, object, 0, NULL, 0))) {
        if (EXWMI_SUCCEEDED(GetHGlobalFromStream(stream, &memory)) && (reference = (const DWORD *)GlobalLock(memory)) != NULL) {
            if (reference[0] == REFERENCE_SIGNATURE && reference[KIND_PLACE] == REFERENCE_STANDARD) process = reference[PROCESS_PLACE] & 0xFFFF;
            GlobalUnlock(memory);
        }
        {   /* back to the beginning, for COM to take its reference back */
            typedef struct { EXWMI_UNKNOWN_METHODS(COM_UNKNOWN); PVOID Read, Write;
                             HRESULT (WINAPI *Seek)(COM_UNKNOWN *self, LONGLONG distance, DWORD from, ULONGLONG *place); } STREAM_METHODS;
            ((const STREAM_METHODS *)stream->Methods)->Seek(stream, 0, 0, NULL);
        }
        CoReleaseMarshalData(stream);
    }
    stream->Methods->Release(stream);
    return process;
}

/*---------------------------------------------------------------------------
  The loaded providers.
---------------------------------------------------------------------------*/
typedef struct { LOADED_PROVIDER *Provider[LOADED_AT_MOST]; DWORD Count; } LIST;

static LIST *TakeList(void)
{
    LIST *list = (LIST *)ExwbemAllocate(sizeof(*list));
    if (list != NULL) list->Count = ExwbemListLoaded(list->Provider, LOADED_AT_MOST);
    return list;
}

static void ReleaseList(LIST *list)
{
    DWORD index;
    for (index = 0; index < list->Count; index++) ExwbemReleaseLoaded(list->Provider[index]);
    ExwbemFree(list);
}

static BOOL IsSameText(LPCWSTR one, LPCWSTR other) { return ExWmiSameName(one != NULL ? one : L"", other != NULL ? other : L""); }

/* Alike in all that Windows XP's object has for a key. */
static BOOL IsSameProvider(const LOADED_PROVIDER *one, const LOADED_PROVIDER *other)
{
    return IsSameText(one->Name, other->Name) && IsSameText(one->NamespaceName, other->NamespaceName) &&
           IsSameText(one->User, other->User) && IsSameText(one->Locale, other->Locale);
}

static BOOL IsFirstOfItsKind(const LIST *list, DWORD place)
{
    DWORD index;
    for (index = 0; index < place; index++) if (IsSameProvider(list->Provider[index], list->Provider[place])) return FALSE;
    return TRUE;
}

/*---------------------------------------------------------------------------
  Objects.
---------------------------------------------------------------------------*/
HRESULT ExwbemNewObject(WBEM_SERVICES *namespace, LPCWSTR className, WBEM_OBJECT **object)
{
    BSTR name = SysAllocString(className);
    WBEM_OBJECT *definition = NULL;
    HRESULT result;
    if (name == NULL) return WBEM_E_OUT_OF_MEMORY_;
    result = namespace->Methods->GetObject(namespace, name, 0, NULL, (PVOID *)&definition, NULL);
    SysFreeString(name);
    if (EXWMI_FAILED(result)) return result;
    result = definition->Methods->SpawnInstance(definition, 0, object);
    definition->Methods->Release(definition);
    return result;
}

/* A number of 64 bits is a text for WMI. */
static HRESULT PutCount(WBEM_OBJECT *object, LPCWSTR counter, DWORD count)
{
    WCHAR property[sizeof(kCounterPrefix) / sizeof(WCHAR) + 32], digits[12];
    DWORD length = 0, index, place = 11;
    for (index = 0; kCounterPrefix[index] != 0; index++) property[length++] = kCounterPrefix[index];
    for (index = 0; (property[length] = counter[index]) != 0; index++) length++;
    digits[place] = 0;
    do digits[--place] = (WCHAR)('0' + count % 10); while ((count /= 10) != 0);
    return ExWmiPutText(object, property, digits + place);
}

static HRESULT PutTextOrEmpty(WBEM_OBJECT *object, LPCWSTR property, LPCWSTR text) { return ExWmiPutText(object, property, text != NULL ? text : L""); }

/* The object for the provider at `place`, with the requests of all that are the same one. */
static HRESULT DescribeProvider(WBEM_SERVICES *namespace, const LIST *list, DWORD place, WBEM_OBJECT **object)
{
    LOADED_PROVIDER *provider = list->Provider[place];
    COM_UNKNOWN *own;
    SERVER server;
    DWORD process = 0, index, kind, count;
    HRESULT result = ExwbemNewObject(namespace, kProvidersClass, object);
    if (EXWMI_FAILED(result)) return result;
    EnterCriticalSection(&provider->Lock);
    own = provider->Provider;
    if (own != NULL) own->Methods->AddRef(own);
    LeaveCriticalSection(&provider->Lock);
    if (own != NULL) {
        process = ProcessOf(own);
        own->Methods->Release(own);
    }
    ExwbemFindServer(&provider->ClassId, &server);
    result = PutTextOrEmpty(*object, L"Namespace", provider->NamespaceName);
    if (EXWMI_SUCCEEDED(result)) result = PutTextOrEmpty(*object, L"Provider", provider->Name);
    if (EXWMI_SUCCEEDED(result)) result = PutTextOrEmpty(*object, L"User", provider->User);
    if (EXWMI_SUCCEEDED(result)) result = PutTextOrEmpty(*object, L"Locale", provider->Locale);
    if (EXWMI_SUCCEEDED(result)) result = ExWmiPutText(*object, L"TransactionIdentifier", L"");
    if (EXWMI_SUCCEEDED(result)) result = ExWmiPutNumber(*object, L"HostingSpecification", server.Hosting);
    if (EXWMI_SUCCEEDED(result)) result = ExWmiPutText(*object, L"HostingGroup", server.Hosting == IN_THE_HOST ? kHostsGroup : L"");
    if (EXWMI_SUCCEEDED(result) && process != 0) result = ExWmiPutNumber(*object, L"HostProcessIdentifier", process);
    for (kind = 0; kind < REQUEST_KINDS && EXWMI_SUCCEEDED(result); kind++) {
        for (index = place, count = 0; index < list->Count; index++)
            if (IsSameProvider(list->Provider[index], provider)) count += (DWORD)list->Provider[index]->Requests[kind];
        result = PutCount(*object, kCounters[kind], count);
    }
    if (EXWMI_SUCCEEDED(result)) result = PutCount(*object, kNeverAsked, 0);
    ExwbemForgetServer(&server);
    if (EXWMI_FAILED(result)) (*object)->Methods->Release(*object);
    return result;
}

static HRESULT DescribeCounters(WBEM_SERVICES *namespace, WBEM_OBJECT **object)
{
    DWORD kind;
    HRESULT result = ExwbemNewObject(namespace, kCountersClass, object);
    if (EXWMI_FAILED(result)) return result;
    for (kind = 0; kind < REQUEST_KINDS && EXWMI_SUCCEEDED(result); kind++) result = PutCount(*object, kCounters[kind], (DWORD)g_requestsOfAll[kind]);
    if (EXWMI_SUCCEEDED(result)) result = PutCount(*object, kNeverAsked, 0);
    if (EXWMI_FAILED(result)) (*object)->Methods->Release(*object);
    return result;
}

static HRESULT HandOver(WBEM_OBJECT_SINK *sink, WBEM_OBJECT *object)
{
    HRESULT result = sink->Methods->Indicate(sink, 1, &object);
    object->Methods->Release(object);
    return result;
}

/*---------------------------------------------------------------------------
  An object's path: Msft_Providers.HostingGroup="...",HostingSpecification=5,...
---------------------------------------------------------------------------*/
/* The path without the server and the namespace. */
static LPCWSTR WithoutNamespace(LPCWSTR path)
{
    LPCWSTR at;
    for (at = path; *at != 0 && *at != '"' && *at != '='; at++) if (*at == ':') return at + 1;
    return path;
}

static BOOL IsOfClass(LPCWSTR path, LPCWSTR className)
{
    path = WithoutNamespace(path);
    for (; *className != 0; className++, path++) if (ExWmiSmallLetter(*path) != ExWmiSmallLetter(*className)) return FALSE;
    return *path == 0 || *path == '.' || *path == '=';
}

/* A key's value, the caller's to free; NULL: the path has not this key, or there is no memory. */
static BSTR KeyInPath(LPCWSTR path, LPCWSTR key)
{
    LPCWSTR at = WithoutNamespace(path), begin;
    DWORD length, index;
    BOOL isIt, isQuoted;
    BSTR value;
    while (*at != 0 && *at != '.') at++;
    while (*at == '.' || *at == ',') {
        at++;
        for (index = 0, isIt = TRUE; *at != 0 && *at != '='; at++) {
            if (key[index] == 0 || ExWmiSmallLetter(*at) != ExWmiSmallLetter(key[index])) isIt = FALSE;
            else index++;
        }
        if (*at == 0) return NULL;
        isIt = isIt && key[index] == 0;
        isQuoted = at[1] == '"';
        begin = at += isQuoted ? 2 : 1;
        for (length = 0; *at != 0 && *at != (isQuoted ? '"' : ','); at++, length++) if (isQuoted && *at == '\\' && at[1] != 0) at++;
        if (isIt) {
            value = SysAllocStringLen(NULL, length);
            for (index = 0; value != NULL && index < length; index++, begin++) {
                if (isQuoted && *begin == '\\') begin++;
                value[index] = *begin;
            }
            return value;
        }
        if (isQuoted && *at == '"') at++;
    }
    return NULL;
}

/* Which of the loaded ones the path means; `count` when it means none. */
static DWORD FindInList(const LIST *list, LPCWSTR path)
{
    BSTR namespaceName = KeyInPath(path, L"Namespace"), name = KeyInPath(path, L"Provider"), user = KeyInPath(path, L"User");
    BSTR locale = KeyInPath(path, L"Locale");
    DWORD index;
    for (index = 0; index < list->Count; index++) {
        const LOADED_PROVIDER *provider = list->Provider[index];
        if (name != NULL && IsSameText(provider->Name, name) && IsSameText(provider->NamespaceName, namespaceName) &&
            IsSameText(provider->User, user) && IsSameText(provider->Locale, locale)) break;
    }
    SysFreeString(namespaceName);
    SysFreeString(name);
    SysFreeString(user);
    SysFreeString(locale);
    return index;
}

/*---------------------------------------------------------------------------
  The requests.
---------------------------------------------------------------------------*/
static HRESULT GetOne(OWN_PROVIDER *provider, BSTR path, PVOID context, WBEM_OBJECT_SINK *sink)
{
    WBEM_OBJECT *object;
    HRESULT result = WBEM_E_NOT_FOUND_;
    (void)context;
    if (IsOfClass(path, kCountersClass)) {
        result = DescribeCounters(provider->Namespace, &object);
    } else if (IsOfClass(path, kProvidersClass)) {
        LIST *list = TakeList();
        DWORD place;
        if (list == NULL) return WBEM_E_OUT_OF_MEMORY_;
        place = FindInList(list, path);
        if (place < list->Count) result = DescribeProvider(provider->Namespace, list, place, &object);
        ReleaseList(list);
    }
    return EXWMI_SUCCEEDED(result) ? HandOver(sink, object) : result;
}

static HRESULT EnumerateAll(OWN_PROVIDER *provider, BSTR className, LONG flags, PVOID context, WBEM_OBJECT_SINK *sink)
{
    WBEM_OBJECT *object;
    LIST *list;
    DWORD place;
    HRESULT result;
    (void)flags; (void)context;
    if (ExWmiSameName(className, kCountersClass)) {
        result = DescribeCounters(provider->Namespace, &object);
        return EXWMI_SUCCEEDED(result) ? HandOver(sink, object) : result;
    }
    if (!ExWmiSameName(className, kProvidersClass)) return WBEM_E_NOT_FOUND_;
    list = TakeList();
    if (list == NULL) return WBEM_E_OUT_OF_MEMORY_;
    for (place = 0, result = S_OK_; place < list->Count && EXWMI_SUCCEEDED(result); place++) {
        if (!IsFirstOfItsKind(list, place)) continue;
        result = DescribeProvider(provider->Namespace, list, place, &object);
        if (EXWMI_SUCCEEDED(result)) result = HandOver(sink, object);
    }
    ReleaseList(list);
    return result;
}

/* Windows XP lets administrators only call the methods. */
static BOOL IsAskedByAdministrator(void)
{
    BYTE authority[6] = { 0, 0, 0, 0, 0, 5 };           /* SECURITY_NT_AUTHORITY */
    PVOID administrators;
    BOOL isMember = FALSE, isClient;
    if (!AllocateAndInitializeSid(authority, 2, SECURITY_BUILTIN_DOMAIN_RID_, DOMAIN_ALIAS_RID_ADMINS_, 0, 0, 0, 0, 0, 0, &administrators)) return FALSE;
    isClient = EXWMI_SUCCEEDED(CoImpersonateClient());
    if (!CheckTokenMembership(NULL, administrators, &isMember)) isMember = FALSE;
    if (isClient) CoRevertToSelf();
    FreeSid(administrators);
    return isMember;
}

/* The method's answer, ReturnValue: nothing went wrong. (Windows XP's has no answer at all.) */
static HRESULT AnswerMethod(WBEM_SERVICES *namespace, BSTR method, WBEM_OBJECT_SINK *sink)
{
    BSTR name = SysAllocString(kProvidersClass);
    WBEM_OBJECT *definition = NULL, *input = NULL, *outputClass = NULL, *output = NULL;
    HRESULT result;
    if (name == NULL) return WBEM_E_OUT_OF_MEMORY_;
    result = namespace->Methods->GetObject(namespace, name, 0, NULL, (PVOID *)&definition, NULL);
    SysFreeString(name);
    if (EXWMI_FAILED(result)) return result;
    result = definition->Methods->GetMethod(definition, method, 0, &input, &outputClass);
    if (EXWMI_SUCCEEDED(result) && outputClass != NULL) {
        result = outputClass->Methods->SpawnInstance(outputClass, 0, &output);
        if (EXWMI_SUCCEEDED(result)) {
            result = ExWmiPutNumber(output, L"ReturnValue", 0);
            if (EXWMI_SUCCEEDED(result)) result = HandOver(sink, output);
            else output->Methods->Release(output);
        }
    }
    if (input != NULL) input->Methods->Release(input);
    if (outputClass != NULL) outputClass->Methods->Release(outputClass);
    definition->Methods->Release(definition);
    return result;
}

static HRESULT Load(WBEM_OBJECT *input)
{
    BSTR namespaceName = input != NULL ? ExWmiText(input, L"Namespace") : NULL, name = input != NULL ? ExWmiText(input, L"Provider") : NULL;
    BSTR withoutServer = namespaceName != NULL ? ExWmiNamespaceOf(namespaceName) : NULL;
    HRESULT result = withoutServer != NULL && name != NULL ? ExwbemLoadProvider(withoutServer, name) : WBEM_E_INVALID_PARAMETER_;
    SysFreeString(withoutServer);
    SysFreeString(namespaceName);
    SysFreeString(name);
    return result;
}

static HRESULT CallMethod(OWN_PROVIDER *provider, BSTR path, BSTR method, PVOID context, WBEM_OBJECT *input, WBEM_OBJECT_SINK *sink)
{
    static const struct { LPCWSTR Name; HRESULT (*Change)(LOADED_PROVIDER *provider); } kMethods[] = {
        { L"Suspend", ExwbemSuspendProvider }, { L"Resume", ExwbemResumeProvider }, { L"UnLoad", ExwbemUnloadProvider },
    };
    HRESULT result = WBEM_E_INVALID_METHOD_, step;
    DWORD index, place, other;
    (void)context;
    if (!IsOfClass(path, kProvidersClass)) return WBEM_E_NOT_FOUND_;
    if (!IsAskedByAdministrator()) return WBEM_E_ACCESS_DENIED_;
    if (ExWmiSameName(method, L"Load")) result = Load(input);
    for (index = 0; index < sizeof(kMethods) / sizeof(kMethods[0]); index++) {
        LIST *list;
        if (!ExWmiSameName(method, kMethods[index].Name)) continue;
        list = TakeList();
        if (list == NULL) return WBEM_E_OUT_OF_MEMORY_;
        place = FindInList(list, path);
        result = place < list->Count ? S_OK_ : WBEM_E_NOT_FOUND_;
        for (other = place; other < list->Count; other++) {
            if (!IsSameProvider(list->Provider[other], list->Provider[place])) continue;
            step = kMethods[index].Change(list->Provider[other]);
            if (EXWMI_FAILED(step)) result = step;
        }
        ReleaseList(list);
        break;
    }
    return EXWMI_SUCCEEDED(result) ? AnswerMethod(provider->Namespace, method, sink) : result;
}

/*---------------------------------------------------------------------------
  The provider.
---------------------------------------------------------------------------*/
HRESULT ExwbemMakeAboutProviders(const EXWMI_GUID *interfaceId, PVOID *object)
{
    static const OWN_PROVIDER_KIND kind = {
        .GetObject = GetOne, .Enumerate = EnumerateAll, .CallMethod = CallMethod,
        .ProvideEvents = ExwbemProvideSelfEvents, .NewQuery = ExwbemNewSelfEventQuery, .CancelQuery = ExwbemCancelSelfEventQuery,
        .StateBytes = sizeof(SELF_EVENT_LISTENER), .End = ExwbemEndSelfEvents,
    };
    return MakeOwnProvider(&kind, interfaceId, object);
}
