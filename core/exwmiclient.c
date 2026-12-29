/*===========================================================================
  exwmiclient.c -- WMI in a few calls (include/exwmiclient.h).
===========================================================================*/
#include "exwmiclient.h"

__declspec(dllimport) HRESULT    WINAPI CoCreateInstance(const EXWMI_GUID *classId, PVOID outer, DWORD context,
                                                         const EXWMI_GUID *interfaceId, PVOID *object);
__declspec(dllimport) HRESULT    WINAPI CoSetProxyBlanket(PVOID proxy, DWORD authentication, DWORD authorization, LPWSTR serverName,
                                                          DWORD authenticationLevel, DWORD impersonationLevel, PVOID identity,
                                                          DWORD capabilities);
__declspec(dllimport) BSTR       WINAPI SysAllocString(LPCWSTR text);
__declspec(dllimport) BSTR       WINAPI SysAllocStringLen(LPCWSTR text, UINT characters);
__declspec(dllimport) void       WINAPI SysFreeString(BSTR text);
__declspec(dllimport) HRESULT    WINAPI VariantClear(WMI_VALUE *value);
__declspec(dllimport) WMI_ARRAY *WINAPI SafeArrayCreateVector(WORD kind, LONG lowestIndex, ULONG count);
__declspec(dllimport) HANDLE     WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID      WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);

#define CLSCTX_INPROC_SERVER_       1u
#define RPC_C_AUTHN_WINNT_          10u
#define RPC_C_AUTHN_LEVEL_CALL_     3u
#define RPC_C_IMP_LEVEL_IMPERSONATE_ 3u
#define WBEM_FLAG_FORWARD_ONLY_     0x20
#define WBEM_INFINITE_              (-1)

/*---------------------------------------------------------------------------
  Asking.
---------------------------------------------------------------------------*/
static HRESULT ConnectWith(const EXWMI_GUID *locatorClass, LPCWSTR namespacePath, WBEM_SERVICES **services)
{
    static const EXWMI_GUID locatorInterface = EXWMI_IID_WBEM_LOCATOR;
    WBEM_LOCATOR *locator;
    BSTR path;
    HRESULT result = CoCreateInstance(locatorClass, NULL, CLSCTX_INPROC_SERVER_, &locatorInterface, (PVOID *)&locator);
    if (EXWMI_FAILED(result)) return result;
    path = SysAllocString(namespacePath);
    result = path != NULL ? locator->Methods->ConnectServer(locator, path, NULL, NULL, NULL, 0, NULL, NULL, services) : E_OUTOFMEMORY_;
    SysFreeString(path);
    locator->Methods->Release(locator);
    return result;
}

HRESULT ExWmiConnectInside(LPCWSTR namespacePath, WBEM_SERVICES **services)
{
    static const EXWMI_GUID locatorClass = EXWMI_CLSID_ADMINISTRATIVE_LOCATOR;
    return ConnectWith(&locatorClass, namespacePath, services);
}

HRESULT ExWmiConnect(LPCWSTR namespacePath, WBEM_SERVICES **services)
{
    static const EXWMI_GUID locatorClass = EXWMI_CLSID_WBEM_LOCATOR;
    HRESULT result = ConnectWith(&locatorClass, namespacePath, services);
    /* whatever the program has set for all of its calls: a provider must be able to
       act for the one who asks */
    if (EXWMI_SUCCEEDED(result))
        CoSetProxyBlanket(*services, RPC_C_AUTHN_WINNT_, 0, NULL, RPC_C_AUTHN_LEVEL_CALL_, RPC_C_IMP_LEVEL_IMPERSONATE_, NULL, 0);
    return result;
}

HRESULT ExWmiQuery(WBEM_SERVICES *services, LPCWSTR text, WBEM_ENUMERATOR **found)
{
    BSTR language = SysAllocString(L"WQL"), query = SysAllocString(text);
    HRESULT result = language != NULL && query != NULL
        ? services->Methods->ExecQuery(services, language, query, WBEM_FLAG_FORWARD_ONLY_, NULL, (PVOID *)found) : E_OUTOFMEMORY_;
    SysFreeString(query);
    SysFreeString(language);
    return result;
}

WBEM_OBJECT *ExWmiNextFound(WBEM_ENUMERATOR *found)
{
    WBEM_OBJECT *object = NULL;
    ULONG returned = 0;
    return found->Methods->Next(found, WBEM_INFINITE_, 1, &object, &returned) == S_OK_ && returned == 1 ? object : NULL;
}

/* All are looked at: a name may have characters a query would have to escape, and
   there are only a few. */
WBEM_OBJECT *ExWmiFindProvider(WBEM_SERVICES *services, LPCWSTR providerName)
{
    WBEM_ENUMERATOR *all;
    WBEM_OBJECT *provider;
    if (EXWMI_FAILED(ExWmiQuery(services, L"SELECT * FROM __Win32Provider", &all))) return NULL;
    while ((provider = ExWmiNextFound(all)) != NULL) {
        BSTR name = ExWmiText(provider, L"Name");
        BOOL isWanted = name != NULL && ExWmiSameName(name, providerName);
        SysFreeString(name);
        if (isWanted) break;
        provider->Methods->Release(provider);
    }
    all->Methods->Release(all);
    return provider;
}

/*---------------------------------------------------------------------------
  Properties.
---------------------------------------------------------------------------*/
BSTR ExWmiText(WBEM_OBJECT *object, LPCWSTR property)
{
    WMI_VALUE value;
    value.Kind = VT_EMPTY_;
    if (EXWMI_FAILED(object->Methods->Get(object, property, 0, &value, NULL, NULL))) return NULL;
    if (value.Kind == VT_BSTR_) return value.Text;
    VariantClear(&value);
    return NULL;
}

DWORD ExWmiNumber(WBEM_OBJECT *object, LPCWSTR property, DWORD whenMissing)
{
    WMI_VALUE value;
    value.Kind = VT_EMPTY_;
    if (EXWMI_FAILED(object->Methods->Get(object, property, 0, &value, NULL, NULL))) return whenMissing;
    if (value.Kind == VT_I4_) return (DWORD)value.Number;
    VariantClear(&value);
    return whenMissing;
}

HRESULT ExWmiPutText(WBEM_OBJECT *object, LPCWSTR property, LPCWSTR text)
{
    WMI_VALUE value;
    HRESULT result;
    value.Kind = VT_BSTR_;
    value.Text = SysAllocString(text);
    if (value.Text == NULL) return E_OUTOFMEMORY_;
    result = object->Methods->Put(object, property, 0, &value, 0);
    SysFreeString(value.Text);
    return result;
}

HRESULT ExWmiPutNumber(WBEM_OBJECT *object, LPCWSTR property, DWORD number)
{
    WMI_VALUE value;
    value.Kind = VT_I4_;
    value.Number = (LONG)number;
    return object->Methods->Put(object, property, 0, &value, 0);
}

BYTE *ExWmiBytes(WBEM_OBJECT *object, LPCWSTR property, DWORD *count)
{
    WMI_VALUE value;
    BYTE *bytes = NULL;
    *count = 0;
    value.Kind = VT_EMPTY_;
    if (EXWMI_FAILED(object->Methods->Get(object, property, 0, &value, NULL, NULL))) return NULL;
    if (value.Kind == (VT_ARRAY_ | VT_UI1_)) bytes = (BYTE *)HeapAlloc(GetProcessHeap(), 0, value.Array->Count + 1);
    if (bytes != NULL) {
        *count = value.Array->Count;
        ExWmiCopyBytes(bytes, value.Array->Data, *count);
    }
    VariantClear(&value);
    return bytes;
}

HRESULT ExWmiPutBytes(WBEM_OBJECT *object, LPCWSTR property, const BYTE *bytes, DWORD count)
{
    WMI_VALUE value;
    HRESULT result;
    value.Kind = VT_ARRAY_ | VT_UI1_;
    value.Array = SafeArrayCreateVector(VT_UI1_, 0, count);
    if (value.Array == NULL) return E_OUTOFMEMORY_;
    ExWmiCopyBytes(value.Array->Data, bytes, count);
    result = object->Methods->Put(object, property, 0, &value, 0);
    VariantClear(&value);
    return result;
}

/*---------------------------------------------------------------------------
  Methods.
---------------------------------------------------------------------------*/
HRESULT ExWmiMethodInput(WBEM_SERVICES *services, LPCWSTR className, LPCWSTR method, WBEM_OBJECT **input)
{
    WBEM_OBJECT *definition = NULL, *inputDefinition = NULL;
    BSTR name = SysAllocString(className);
    HRESULT result = name != NULL ? services->Methods->GetObject(services, name, 0, NULL, (PVOID *)&definition, NULL) : E_OUTOFMEMORY_;
    *input = NULL;
    if (EXWMI_SUCCEEDED(result)) result = definition->Methods->GetMethod(definition, method, 0, &inputDefinition, NULL);
    if (EXWMI_SUCCEEDED(result))
        result = inputDefinition != NULL ? inputDefinition->Methods->SpawnInstance(inputDefinition, 0, input) : WBEM_E_INVALID_PARAMETER_;
    if (inputDefinition != NULL) inputDefinition->Methods->Release(inputDefinition);
    if (definition != NULL) definition->Methods->Release(definition);
    SysFreeString(name);
    return result;
}

HRESULT ExWmiCall(WBEM_SERVICES *services, LPCWSTR className, LPCWSTR method, WBEM_OBJECT *input, WBEM_OBJECT **output)
{
    BSTR path = SysAllocString(className), name = SysAllocString(method);
    HRESULT result;
    if (output != NULL) *output = NULL;
    result = path != NULL && name != NULL ? services->Methods->ExecMethod(services, path, name, 0, NULL, input, (PVOID *)output, NULL)
                                          : E_OUTOFMEMORY_;
    SysFreeString(name);
    SysFreeString(path);
    return result;
}

/*---------------------------------------------------------------------------
  Names of namespaces.
---------------------------------------------------------------------------*/
static BOOL IsSlash(WCHAR character) { return character == '\\' || character == '/'; }

BSTR ExWmiNamespaceOf(LPCWSTR path)
{
    BSTR name;
    LPWSTR at;
    if (IsSlash(path[0]) && IsSlash(path[1])) {
        for (path += 2; *path != 0 && !IsSlash(*path); path++) { }
        if (*path != 0) path++;
    }
    name = SysAllocString(path);
    for (at = name; at != NULL && *at != 0; at++) if (*at == '/') *at = '\\';
    return name;
}

/*---------------------------------------------------------------------------
  Calls to other processes.
---------------------------------------------------------------------------*/
BOOL ExWmiIsProcessGone(HRESULT result)
{
    static const HRESULT kProcessIsGone[] = {
        (HRESULT)0x800706BAL,                   /* RPC_S_SERVER_UNAVAILABLE   */
        (HRESULT)0x800706BEL,                   /* RPC_S_CALL_FAILED          */
        (HRESULT)0x800706BFL,                   /* RPC_S_CALL_FAILED_DNE      */
        (HRESULT)0x80010007L,                   /* RPC_E_SERVER_DIED          */
        (HRESULT)0x80010012L,                   /* RPC_E_SERVER_DIED_DNE      */
        RPC_E_DISCONNECTED_
    };
    DWORD index;
    for (index = 0; index < sizeof(kProcessIsGone) / sizeof(kProcessIsGone[0]); index++)
        if (result == kProcessIsGone[index]) return TRUE;
    return FALSE;
}
