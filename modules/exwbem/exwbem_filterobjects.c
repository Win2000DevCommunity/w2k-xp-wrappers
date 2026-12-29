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
    - A filter the program writes becomes one of the service's class; the two go with the
      query (exwbem_subscription.h). As on Windows XP, nobody looks at an EventAccess when it
      is written: a filter gets no events when it is no security descriptor.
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

/* The two properties out of the query and into their own places; all of it or, without
   memory, nothing. */
static void SplitQuery(WBEM_OBJECT *filter)
{
    BSTR text = ExWmiText(filter, kQuery), access = NULL, namespaceName = NULL, query = NULL;
    DWORD begin, length, rest = 0, queryBegin;
    BOOL hasAccess, hasNamespace = TRUE;
    if (text == NULL) return;
    hasAccess = ExwbemSplitAccess(text, &begin, &length, &rest);
    if (hasAccess) access = SysAllocStringLen(text + begin, length);
    if (ExwbemSplitFarQuery(text + rest, &begin, &length, &queryBegin)) {
        namespaceName = SysAllocStringLen(text + rest + begin, length);
        query = SysAllocString(text + rest + queryBegin);
    } else if (ExwbemIsNearQuery(text + rest, &length)) {
        namespaceName = ExWmiText(filter, L"__NAMESPACE");
        query = SysAllocStringLen(text + rest, length);
    } else {
        hasNamespace = FALSE;
        if (hasAccess) query = SysAllocString(text + rest);
    }
    if (query != NULL && (!hasAccess || (access != NULL && EXWMI_SUCCEEDED(ExWmiPutText(filter, kEventAccess, access)))) &&
        (!hasNamespace || (namespaceName != NULL && EXWMI_SUCCEEDED(ExWmiPutText(filter, kEventNamespace, namespaceName)))))
        ExWmiPutText(filter, kQuery, query);
    SysFreeString(query);
    SysFreeString(namespaceName);
    SysFreeString(access);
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

/* NULL: the filter does not say it. `isOwn`: the namespace is the one the filter lies in. */
static HRESULT PutIntoQuery(WBEM_OBJECT *filter, LPCWSTR eventAccess, LPCWSTR eventNamespace, BOOL isOwn)
{
    BSTR query = ExWmiText(filter, kQuery);
    LPCWSTR parts[8];
    DWORD count = 0;
    HRESULT result;
    if (query == NULL) return S_OK_;                                    /* the service says what it thinks of that */
    if (eventAccess != NULL) {
        parts[count++] = ACCESS_BEGIN;
        parts[count++] = eventAccess;
        parts[count++] = KEPT_PROPERTY_END;
    }
    if (eventNamespace != NULL && !isOwn) {
        parts[count++] = FAR_QUERY_BEGIN;
        parts[count++] = eventNamespace;
        parts[count++] = KEPT_PROPERTY_END;
    }
    parts[count++] = query;
    if (eventNamespace != NULL && isOwn) parts[count++] = NEAR_QUERY_END;
    if (eventNamespace != NULL && ExWmiHasWord(eventNamespace, L"\"")) result = WBEM_E_INVALID_NAMESPACE_;
    else if (eventAccess != NULL && ExWmiHasWord(eventAccess, L"\"")) result = WBEM_E_INVALID_PARAMETER_;
    else result = PutQuery(filter, parts, count);
    SysFreeString(query);
    return result;
}

/* A filter of `class`, the service's own, for `filter`, the program's. */
static HRESULT MakeStored(WBEM_OBJECT *class, WBEM_OBJECT *filter, WBEM_OBJECT **stored)
{
    BSTR eventNamespace = ExWmiText(filter, kEventNamespace), eventAccess = ExWmiText(filter, kEventAccess);
    BSTR own = ExWmiText(class, L"__NAMESPACE"), wanted = NULL;
    BOOL hasNamespace = eventNamespace != NULL && eventNamespace[0] != 0;
    HRESULT result = class->Methods->SpawnInstance(class, 0, stored);
    if (EXWMI_FAILED(result)) *stored = NULL;
    else result = CopyValues(filter, *stored);
    if (EXWMI_SUCCEEDED(result) && hasNamespace && (wanted = ExWmiNamespaceOf(eventNamespace)) == NULL) result = WBEM_E_OUT_OF_MEMORY_;     /* without a computer's name */
    if (EXWMI_SUCCEEDED(result) && (hasNamespace || eventAccess != NULL))
        result = PutIntoQuery(*stored, eventAccess, hasNamespace ? eventNamespace : NULL, wanted != NULL && own != NULL && ExWmiSameName(wanted, own));
    SysFreeString(wanted);
    SysFreeString(own);
    SysFreeString(eventAccess);
    SysFreeString(eventNamespace);
    if (EXWMI_FAILED(result) && *stored != NULL) {
        (*stored)->Methods->Release(*stored);
        *stored = NULL;
    }
    return result;
}

HRESULT ExwbemStoredFilter(WBEM_SERVICES *services, WBEM_OBJECT *object, WBEM_OBJECT **stored)
{
    WBEM_OBJECT *class = NULL;
    BSTR path;
    HRESULT result;
    *stored = NULL;
    if (object == NULL || !ExwbemIsWide(object, kFiltersProperties) || !IsOfFilterClass(object)) return S_FALSE_;
    path = SysAllocString(kFilterClass);
    if (path == NULL) return WBEM_E_OUT_OF_MEMORY_;
    result = services->Methods->GetObject(services, path, 0, NULL, (PVOID *)&class, NULL);
    SysFreeString(path);
    if (EXWMI_FAILED(result)) return result;
    result = ExwbemIsWide(class, kFiltersProperties) ? S_FALSE_ /* Windows XP's service */ : MakeStored(class, object, stored);
    class->Methods->Release(class);
    return result;
}
