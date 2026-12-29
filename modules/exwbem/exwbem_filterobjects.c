/*===========================================================================
  exwbem_filterobjects.c -- the filter of a permanent subscription (__EventFilter) as a
                            program of Windows XP's time knows it, with EventNamespace and
                            EventAccess.

  WHY
  ---
      instance of __EventFilter
      {
        Name = "New programs";  EventNamespace = "root\\cimv2";
        QueryLanguage = "WQL";  Query = "SELECT * FROM __InstanceCreationEvent ...";
      };
  in root\subscription is how every program and every class file since Windows XP makes a
  permanent subscription. Windows 2000's class has neither property: Put says
  WBEM_E_NOT_FOUND, and the class file is refused.

  HOW IT IS DONE HERE
  -------------------
  In the proxy of a namespace, in the program (exwbem_namespace.c, exwbem_answers.c):
    - What the service gives for this class, the class or a filter, gets the two properties
      (exwbem_wider.c).
    - A filter the program writes becomes one of the service's class; its EventNamespace goes
      with the query (exwbem_subscription.h).
  EventAccess says, in Windows XP, whose events a filter takes: every event has a security
  descriptor there. Windows 2000's events have none, so a filter with it is refused
  (WBEM_E_NOT_SUPPORTED) and does not take events it should not.
  A service on another computer may be Windows XP's: its class has the properties already,
  and everything goes as it is.
===========================================================================*/
#include "exwbem_subscription.h"
#include "exwmiclient.h"

__declspec(dllimport) BSTR    WINAPI SysAllocString(LPCWSTR text);
__declspec(dllimport) BSTR    WINAPI SysAllocStringLen(LPCWSTR text, UINT length);
__declspec(dllimport) void    WINAPI SysFreeString(BSTR text);
__declspec(dllimport) INT     WINAPI lstrlenW(LPCWSTR text);
__declspec(dllimport) HRESULT WINAPI VariantClear(WMI_VALUE *value);
__declspec(dllimport) HRESULT WINAPI SafeArrayDestroy(WMI_ARRAY *array);

#define CIM_STRING_                     8
#define WBEM_FLAG_NONSYSTEM_ONLY_       0x40

static const WCHAR kFilterClass[] = L"__EventFilter", kEventNamespace[] = L"EventNamespace", kEventAccess[] = L"EventAccess", kQuery[] = L"Query";
static const ADDED_PROPERTY kFiltersProperties[] = {
    { kEventNamespace, CIM_STRING_, kFilterClass }, { kEventAccess, CIM_STRING_, kFilterClass }
};

/* Most requests are about something else and need not be looked at any further. Without a
   name, all classes are meant. */
BOOL ExwbemNamesFilters(LPCWSTR text)
{
    return text == NULL || text[0] == 0 || ExWmiHasWord(text, kFilterClass) || ExWmiHasWord(text, L"__IndicationRelated") ||
           ExWmiHasWord(text, L"__SystemClass") || ExWmiHasWord(text, L"meta_class");
}

static BOOL IsOfFilterClass(WBEM_OBJECT *object)
{
    BSTR name = ExWmiText(object, L"__CLASS");
    BOOL isIt = name != NULL && ExWmiSameName(name, kFilterClass);
    SysFreeString(name);
    return isIt;
}

/*---------------------------------------------------------------------------
  From the service to the program.
---------------------------------------------------------------------------*/

/* The namespace out of the query and into its own property. */
static void SplitQuery(WBEM_OBJECT *filter)
{
    BSTR text = ExWmiText(filter, kQuery), namespaceName = NULL, query = NULL;
    DWORD begin, length, queryBegin;
    if (text != NULL && ExwbemSplitFarQuery(text, &begin, &length, &queryBegin)) {
        namespaceName = SysAllocStringLen(text + begin, length);
        query = SysAllocString(text + queryBegin);
    } else if (text != NULL && ExwbemIsNearQuery(text, &length)) {
        namespaceName = ExWmiText(filter, L"__NAMESPACE");
        query = SysAllocStringLen(text, length);
    }
    if (namespaceName != NULL && query != NULL && EXWMI_SUCCEEDED(ExWmiPutText(filter, kEventNamespace, namespaceName)))
        ExWmiPutText(filter, kQuery, query);
    SysFreeString(query);
    SysFreeString(namespaceName);
    SysFreeString(text);
}

WBEM_OBJECT *ExwbemShowFilter(WBEM_OBJECT *object)
{
    WBEM_OBJECT *shown;
    if (!IsOfFilterClass(object)) return NULL;
    shown = ExwbemMakeWider(object, kFiltersProperties, sizeof(kFiltersProperties) / sizeof(kFiltersProperties[0]));
    if (shown != NULL) SplitQuery(shown);
    return shown;
}

/*---------------------------------------------------------------------------
  From the program to the service.
---------------------------------------------------------------------------*/

/* Every value the service's class has a place for. */
static HRESULT CopyValues(WBEM_OBJECT *from, WBEM_OBJECT *to)
{
    WMI_ARRAY *names = NULL;
    HRESULT result = to->Methods->GetNames(to, NULL, WBEM_FLAG_NONSYSTEM_ONLY_, NULL, &names);
    DWORD index;
    if (EXWMI_FAILED(result)) return result;
    for (index = 0; EXWMI_SUCCEEDED(result) && index < names->Count; index++) {
        LPCWSTR name = ((BSTR *)names->Data)[index];
        WMI_VALUE value;
        value.Kind = VT_EMPTY_;
        if (EXWMI_FAILED(from->Methods->Get(from, name, 0, &value, NULL, NULL))) continue;
        if (value.Kind != VT_NULL_) result = to->Methods->Put(to, name, 0, &value, 0);
        VariantClear(&value);
    }
    SafeArrayDestroy(names);
    return result;
}

/* `parts`: one behind the other. */
static HRESULT PutQuery(WBEM_OBJECT *filter, const LPCWSTR *parts, DWORD count)
{
    DWORD length = 0, index;
    BSTR text;
    HRESULT result;
    for (index = 0; index < count; index++) length += (DWORD)lstrlenW(parts[index]);
    text = SysAllocStringLen(NULL, length);
    if (text == NULL) return WBEM_E_OUT_OF_MEMORY_;
    for (index = 0, length = 0; index < count; index++) {
        DWORD characters = (DWORD)lstrlenW(parts[index]);
        ExWmiCopyBytes(text + length, parts[index], characters * sizeof(WCHAR));
        length += characters;
    }
    result = ExWmiPutText(filter, kQuery, text);
    SysFreeString(text);
    return result;
}

/* `isOwn`: it is the one the filter lies in. */
static HRESULT PutNamespaceIntoQuery(WBEM_OBJECT *filter, LPCWSTR eventNamespace, BOOL isOwn)
{
    BSTR query = ExWmiText(filter, kQuery);
    LPCWSTR near[2] = { query, NEAR_QUERY_END }, far[4] = { FAR_QUERY_BEGIN, eventNamespace, FAR_QUERY_MIDDLE, query };
    HRESULT result;
    if (query == NULL) return S_OK_;                                    /* the service says what it thinks of that */
    if (ExWmiHasWord(eventNamespace, L"\"")) result = WBEM_E_INVALID_NAMESPACE_;
    else result = isOwn ? PutQuery(filter, near, 2) : PutQuery(filter, far, 4);
    SysFreeString(query);
    return result;
}

/* A filter of `class`, the service's own, for `filter`, the program's. */
static HRESULT MakeStored(WBEM_OBJECT *class, WBEM_OBJECT *filter, LPCWSTR eventNamespace, WBEM_OBJECT **stored)
{
    HRESULT result = class->Methods->SpawnInstance(class, 0, stored);
    if (EXWMI_FAILED(result)) {
        *stored = NULL;
        return result;
    }
    result = CopyValues(filter, *stored);
    if (EXWMI_SUCCEEDED(result) && eventNamespace != NULL && eventNamespace[0] != 0) {
        BSTR own = ExWmiText(class, L"__NAMESPACE"), wanted = ExWmiNamespaceOf(eventNamespace);         /* without a computer's name */
        if (wanted == NULL) result = WBEM_E_OUT_OF_MEMORY_;
        else result = PutNamespaceIntoQuery(*stored, eventNamespace, own != NULL && ExWmiSameName(wanted, own));
        SysFreeString(wanted);
        SysFreeString(own);
    }
    if (EXWMI_FAILED(result)) {
        (*stored)->Methods->Release(*stored);
        *stored = NULL;
    }
    return result;
}

HRESULT ExwbemStoredFilter(WBEM_SERVICES *services, WBEM_OBJECT *object, WBEM_OBJECT **stored)
{
    WBEM_OBJECT *class = NULL;
    BSTR path, eventNamespace, eventAccess;
    HRESULT result;
    *stored = NULL;
    if (object == NULL || !ExwbemIsWide(object, kFiltersProperties) || !IsOfFilterClass(object)) return S_FALSE_;
    path = SysAllocString(kFilterClass);
    if (path == NULL) return WBEM_E_OUT_OF_MEMORY_;
    result = services->Methods->GetObject(services, path, 0, NULL, (PVOID *)&class, NULL);
    SysFreeString(path);
    if (EXWMI_FAILED(result)) return result;
    if (ExwbemIsWide(class, kFiltersProperties)) result = S_FALSE_;     /* Windows XP's service */
    else {
        eventNamespace = ExWmiText(object, kEventNamespace);
        eventAccess = ExWmiText(object, kEventAccess);
        result = eventAccess != NULL && eventAccess[0] != 0 ? WBEM_E_NOT_SUPPORTED_ : MakeStored(class, object, eventNamespace, stored);
        SysFreeString(eventAccess);
        SysFreeString(eventNamespace);
    }
    class->Methods->Release(class);
    return result;
}
