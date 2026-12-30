/*===========================================================================
  exwmiprv_revive.c -- "/revive": the WMI service loads the event providers of a host that
                       has been ended, and gives them all queries again.

  WHY
  ---
  Windows 2000's event system starts an event provider when somebody listens, and then
  waits to be told. When the provider's process ends the event system does not notice, and
  those who listen hear nothing more. (A provider that is asked for something is started
  anew: the service notices when it asks. Windows XP's service watches its provider hosts.)

  HOW
  ---
  The event system reads the registration of an event provider, an instance of
  __EventProviderRegistration, whenever somebody writes it: the provider may come in when
  others listen already. It lets go what it had of the provider, loads it and hands it
  every query it can answer. A registration that is written once more as it is does the
  same. So all such registrations of this program's providers are written once more, in
  every namespace. For one nobody listens to no provider is loaded.

  ExWrapper's service runs this when a host has been ended
  (modules/exsvchost/exsvchost_wmihost.c). The host does it itself for one provider, when
  the service has to ask it once more who may listen (exwmiprv_admission.c).
===========================================================================*/
#include "exwmiprv.h"
#include "exwmiclient.h"

#define WBEM_FLAG_UPDATE_ONLY_          0x1
#define NAMESPACE_CHARACTERS            512
#define DEEPEST_NAMESPACE               16u
#define GATHERED_AT_MOST                64

/* What a query finds: gathered before anything is changed. */
typedef struct { WBEM_OBJECT *Object[GATHERED_AT_MOST]; DWORD Count; } GATHERED;

static void Gather(WBEM_SERVICES *services, LPCWSTR query, GATHERED *gathered)
{
    WBEM_ENUMERATOR *found;
    gathered->Count = 0;
    if (EXWMI_FAILED(ExWmiQuery(services, query, &found))) return;
    while (gathered->Count < GATHERED_AT_MOST && (gathered->Object[gathered->Count] = ExWmiNextFound(found)) != NULL) gathered->Count++;
    found->Methods->Release(found);
}

/* "\\.\root\cimv2:__Win32Provider.Name=..." without the server and the namespace. */
static LPCWSTR PathInNamespace(LPCWSTR path)
{
    LPCWSTR at;
    for (at = path; *at != 0 && *at != '"'; at++) if (*at == ':') return at + 1;
    return path;
}

/* Whether the provider that is registered is one of this program's. */
static BOOL IsForOurProvider(WBEM_SERVICES *services, WBEM_OBJECT *registration)
{
    BSTR reference = ExWmiText(registration, L"Provider");
    BSTR path = reference != NULL ? SysAllocString(PathInNamespace(reference)) : NULL, classText = NULL;
    WBEM_OBJECT *provider = NULL;
    BOOL isOurs;
    if (path != NULL && EXWMI_SUCCEEDED(services->Methods->GetObject(services, path, 0, NULL, (PVOID *)&provider, NULL))) {
        classText = ExWmiText(provider, L"CLSID");
        provider->Methods->Release(provider);
    }
    isOurs = IsOurProvider(classText);
    SysFreeString(classText);
    SysFreeString(path);
    SysFreeString(reference);
    return isOurs;
}

/* Whether it is the one of the provider with this name: '...Name="NAME"'. */
static BOOL IsRegistrationOf(WBEM_OBJECT *registration, LPCWSTR provider)
{
    BSTR reference = ExWmiText(registration, L"Provider");
    LPWSTR name = reference, end;
    BOOL isIt;
    while (name != NULL && *name != 0 && *name != '"') name++;
    if (name == NULL || *name == 0) {
        SysFreeString(reference);
        return FALSE;
    }
    for (end = ++name; *end != 0 && *end != '"'; end++) { }
    *end = 0;
    isIt = ExWmiSameName(name, provider);
    SysFreeString(reference);
    return isIt;
}

/* `path` + "\" + `name` in a buffer of NAMESPACE_CHARACTERS; FALSE when it does not fit. */
static BOOL PathBelow(LPCWSTR path, LPCWSTR name, WCHAR *below)
{
    DWORD length = 0;
    for (; *path != 0 && length < NAMESPACE_CHARACTERS; path++) below[length++] = *path;
    if (length < NAMESPACE_CHARACTERS) below[length++] = '\\';
    for (; *name != 0 && length < NAMESPACE_CHARACTERS; name++) below[length++] = *name;
    if (length >= NAMESPACE_CHARACTERS) return FALSE;
    below[length] = 0;
    return TRUE;
}

HRESULT ReviveProvider(WBEM_SERVICES *services, LPCWSTR provider)
{
    GATHERED gathered;
    DWORD index;
    HRESULT result = S_OK_, step;
    Gather(services, L"SELECT * FROM __EventProviderRegistration", &gathered);
    for (index = 0; index < gathered.Count; index++) {
        WBEM_OBJECT *registration = gathered.Object[index];
        if (IsRegistrationOf(registration, provider)) {
            step = services->Methods->PutInstance(services, registration, WBEM_FLAG_UPDATE_ONLY_, NULL, NULL);
            if (EXWMI_FAILED(step)) result = step;
        }
        registration->Methods->Release(registration);
    }
    return result;
}

/* A namespace and those below it. The first failure is told, the others are not kept from it. */
static HRESULT ReviveNamespace(LPCWSTR path, DWORD depth)
{
    WCHAR below[NAMESPACE_CHARACTERS];
    WBEM_SERVICES *services;
    GATHERED gathered;
    DWORD index;
    HRESULT result = ExWmiConnect(path, &services), step;
    if (EXWMI_FAILED(result)) return result;
    Gather(services, L"SELECT * FROM __EventProviderRegistration", &gathered);
    for (index = 0; index < gathered.Count; index++) {
        WBEM_OBJECT *registration = gathered.Object[index];
        if (IsForOurProvider(services, registration)) {
            step = services->Methods->PutInstance(services, registration, WBEM_FLAG_UPDATE_ONLY_, NULL, NULL);
            if (EXWMI_FAILED(step) && EXWMI_SUCCEEDED(result)) result = step;
        }
        registration->Methods->Release(registration);
    }
    Gather(services, L"SELECT * FROM __Namespace", &gathered);
    services->Methods->Release(services);
    for (index = 0; index < gathered.Count; index++) {
        BSTR name = ExWmiText(gathered.Object[index], L"Name");
        gathered.Object[index]->Methods->Release(gathered.Object[index]);
        step = name != NULL && depth < DEEPEST_NAMESPACE && PathBelow(path, name, below) ? ReviveNamespace(below, depth + 1) : S_OK_;
        if (EXWMI_FAILED(step) && EXWMI_SUCCEEDED(result)) result = step;
        SysFreeString(name);
    }
    return result;
}

HRESULT ReviveEventProviders(void) { return ReviveNamespace(L"root", 0); }
