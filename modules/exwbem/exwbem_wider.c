/*===========================================================================
  exwbem_wider.c -- an object with properties its class does not have in Windows 2000's
                    WMI database.

  WHY
  ---
  Windows XP gave some of WMI's own classes more properties: every event has a TIME_CREATED
  (__Event), the filter of a permanent subscription an EventNamespace (__EventFilter).
  Windows 2000's service makes these classes itself and lets nobody change them. But an
  object carries the description of its class with it. Whoever is handed one that has the
  property can ask it for that, in any program and on any computer it goes to.

  HOW IT IS DONE HERE
  -------------------
  A class is made that has all the object's class has -- its name and the classes above it,
  the properties with their types, qualifiers and origins -- and behind them the additional
  ones, as if the class they come from had them. An instance of it takes over the object's
  values and its place (server and namespace). Windows 2000 has what that needs: an empty
  class (CLSID_WbemClassObject) and the interface with which classes of other computers are
  put together (IWbemConstructClassObject). The service is not asked for anything, so this
  can also be done while it hands out an event.
===========================================================================*/
#include "exwbem.h"
#include "exwmiclient.h"

__declspec(dllimport) void    WINAPI SysFreeString(BSTR text);
__declspec(dllimport) HRESULT WINAPI VariantClear(WMI_VALUE *value);
__declspec(dllimport) HRESULT WINAPI SafeArrayDestroy(WMI_ARRAY *array);
__declspec(dllimport) HRESULT WINAPI CoCreateInstance(const EXWMI_GUID *classId, PVOID outer, DWORD context, const EXWMI_GUID *interfaceId,
                                                      PVOID *object);

#define CLSCTX_INPROC_SERVER_           1u
#define WBEM_FLAG_NONSYSTEM_ONLY_       0x40
#define WBEM_GENUS_CLASS_               1u
#define FLAVORS_TO_KEEP                 0x93            /* where a qualifier goes to and whether it may be changed; WBEM_FLAVOR_AMENDED */

/* IWbemConstructClassObject. */
typedef struct _CLASS_CONSTRUCTION CLASS_CONSTRUCTION;
typedef struct {
    EXWMI_UNKNOWN_METHODS(CLASS_CONSTRUCTION);
    HRESULT (WINAPI *SetInheritanceChain)(CLASS_CONSTRUCTION *self, LONG count, const LPCWSTR *ancestors);  /* the first of all first */
    HRESULT (WINAPI *SetPropertyOrigin)(CLASS_CONSTRUCTION *self, LPCWSTR property, LONG ancestor);         /* a place in that chain */
    HRESULT (WINAPI *SetMethodOrigin)(CLASS_CONSTRUCTION *self, LPCWSTR method, LONG ancestor);
    HRESULT (WINAPI *SetServerNamespace)(CLASS_CONSTRUCTION *self, LPCWSTR server, LPCWSTR namespaceName);
} CLASS_CONSTRUCTION_METHODS;
struct _CLASS_CONSTRUCTION { const CLASS_CONSTRUCTION_METHODS *Methods; };

static const EXWMI_GUID kClsidClassObject =  { 0x9A653086, 0x174F, 0x11D2, { 0xB5, 0xF9, 0x00, 0x10, 0x4B, 0x70, 0x3E, 0xFD } };
static const EXWMI_GUID kIidClassObject =    EXWMI_IID_WBEM_CLASS_OBJECT;
static const EXWMI_GUID kIidConstruction =   { 0x9EF76194, 0x70D5, 0x11D1, { 0xAD, 0x90, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } };

/*---------------------------------------------------------------------------
  The class.
---------------------------------------------------------------------------*/
static CLASS_CONSTRUCTION *ConstructionOf(WBEM_OBJECT *object)
{
    CLASS_CONSTRUCTION *construction;
    return EXWMI_SUCCEEDED(object->Methods->QueryInterface(object, &kIidConstruction, (PVOID *)&construction)) ? construction : NULL;
}

/* The names of an object's properties, without WMI's own ("__CLASS"); NULL: none or no memory. */
static WMI_ARRAY *PropertiesOf(WBEM_OBJECT *object)
{
    WMI_ARRAY *names = NULL;
    return EXWMI_SUCCEEDED(object->Methods->GetNames(object, NULL, WBEM_FLAG_NONSYSTEM_ONLY_, NULL, &names)) ? names : NULL;
}
static BSTR NameAt(const WMI_ARRAY *names, DWORD index) { return ((BSTR *)names->Data)[index]; }

/* `from` and `to` may be NULL, and are let go. What the new class has set itself stays. */
static void CopyQualifiers(QUALIFIER_SET *from, QUALIFIER_SET *to)
{
    WMI_ARRAY *names = NULL;
    DWORD index;
    if (from != NULL && to != NULL && EXWMI_SUCCEEDED(from->Methods->GetNames(from, 0, &names))) {
        for (index = 0; index < names->Count; index++) {
            WMI_VALUE value;
            LONG flavor = 0;
            value.Kind = VT_EMPTY_;
            if (EXWMI_FAILED(from->Methods->Get(from, NameAt(names, index), 0, &value, &flavor))) continue;
            to->Methods->Put(to, NameAt(names, index), &value, flavor & FLAVORS_TO_KEEP);
            VariantClear(&value);
        }
        SafeArrayDestroy(names);
    }
    if (from != NULL) from->Methods->Release(from);
    if (to != NULL) to->Methods->Release(to);
}

static void CopyPropertysQualifiers(WBEM_OBJECT *from, WBEM_OBJECT *to, LPCWSTR property)
{
    PVOID ofFrom = NULL, ofTo = NULL;
    if (EXWMI_FAILED(from->Methods->GetPropertyQualifierSet(from, property, &ofFrom))) ofFrom = NULL;
    if (EXWMI_FAILED(to->Methods->GetPropertyQualifierSet(to, property, &ofTo))) ofTo = NULL;
    CopyQualifiers((QUALIFIER_SET *)ofFrom, (QUALIFIER_SET *)ofTo);
}

static void CopyClassQualifiers(WBEM_OBJECT *from, WBEM_OBJECT *to)
{
    PVOID ofFrom = NULL, ofTo = NULL;
    if (EXWMI_FAILED(from->Methods->GetQualifierSet(from, &ofFrom))) ofFrom = NULL;
    if (EXWMI_FAILED(to->Methods->GetQualifierSet(to, &ofTo))) ofTo = NULL;
    CopyQualifiers((QUALIFIER_SET *)ofFrom, (QUALIFIER_SET *)ofTo);
}

/* A property has come into the class at `origin`. The last place of the chain is the class
   itself, where a new property is from anyway. */
static void SetOrigin(CLASS_CONSTRUCTION *construction, LPCWSTR property, LPCWSTR origin, const LPCWSTR *ancestors, DWORD count)
{
    DWORD place;
    for (place = 0; place < count; place++)
        if (ExWmiSameName(ancestors[place], origin)) construction->Methods->SetPropertyOrigin(construction, property, (LONG)place);
}

/* The classes above the object's, and where each property is from. */
static BOOL PutIntoHierarchy(WBEM_OBJECT *object, WBEM_OBJECT *made, const WMI_ARRAY *properties, const ADDED_PROPERTY *added, DWORD addedCount)
{
    CLASS_CONSTRUCTION *construction = ConstructionOf(made);
    const LPCWSTR *ancestors = NULL;
    WMI_ARRAY *derivation;
    WMI_VALUE value;
    DWORD count, index;
    BOOL isDone = FALSE;
    value.Kind = VT_EMPTY_;
    if (construction == NULL) return FALSE;
    if (EXWMI_SUCCEEDED(object->Methods->Get(object, L"__DERIVATION", 0, &value, NULL, NULL)) && value.Kind == (VT_ARRAY_ | VT_BSTR_)) {
        derivation = value.Array;                                               /* the nearest one first */
        count = derivation->Count;
        ancestors = (const LPCWSTR *)ExwbemAllocate((count + 1) * sizeof(*ancestors));
        if (ancestors != NULL) {
            for (index = 0; index < count; index++) ((LPCWSTR *)ancestors)[index] = NameAt(derivation, count - 1 - index);
            isDone = EXWMI_SUCCEEDED(construction->Methods->SetInheritanceChain(construction, (LONG)count, ancestors));
            for (index = 0; isDone && index < properties->Count; index++) {
                BSTR origin = NULL;
                if (EXWMI_FAILED(object->Methods->GetPropertyOrigin(object, NameAt(properties, index), &origin)) || origin == NULL) continue;
                SetOrigin(construction, NameAt(properties, index), origin, ancestors, count);
                SysFreeString(origin);
            }
            for (index = 0; isDone && index < addedCount; index++) SetOrigin(construction, added[index].Name, added[index].Origin, ancestors, count);
            ExwbemFree((PVOID)ancestors);
        }
    }
    VariantClear(&value);
    construction->Methods->Release(construction);
    return isDone;
}

WBEM_OBJECT *ExwbemMakeWiderClass(WBEM_OBJECT *object, const ADDED_PROPERTY *added, DWORD count)
{
    WMI_ARRAY *properties = PropertiesOf(object);
    BSTR name = ExWmiText(object, L"__CLASS");
    WBEM_OBJECT *made = NULL;
    HRESULT result = WBEM_E_NOT_FOUND_;
    DWORD index;
    LONG type;
    if (properties != NULL && name != NULL) result = CoCreateInstance(&kClsidClassObject, NULL, CLSCTX_INPROC_SERVER_, &kIidClassObject, (PVOID *)&made);
    if (EXWMI_FAILED(result)) made = NULL;
    else {
        result = ExWmiPutText(made, L"__CLASS", name);
        for (index = 0; EXWMI_SUCCEEDED(result) && index < properties->Count; index++) {
            result = object->Methods->Get(object, NameAt(properties, index), 0, NULL, &type, NULL);
            if (EXWMI_SUCCEEDED(result)) result = made->Methods->Put(made, NameAt(properties, index), 0, NULL, type);
            if (EXWMI_SUCCEEDED(result)) CopyPropertysQualifiers(object, made, NameAt(properties, index));
        }
        for (index = 0; EXWMI_SUCCEEDED(result) && index < count; index++)
            result = made->Methods->Put(made, added[index].Name, 0, NULL, added[index].Type);
        CopyClassQualifiers(object, made);
        if (EXWMI_FAILED(result) || !PutIntoHierarchy(object, made, properties, added, count)) {
            made->Methods->Release(made);
            made = NULL;
        }
    }
    if (properties != NULL) SafeArrayDestroy(properties);
    SysFreeString(name);
    return made;
}

/*---------------------------------------------------------------------------
  The object.
---------------------------------------------------------------------------*/

WBEM_OBJECT *ExwbemMakeInstanceLike(WBEM_OBJECT *class, WBEM_OBJECT *object)
{
    WMI_ARRAY *properties = PropertiesOf(object);
    CLASS_CONSTRUCTION *construction;
    WBEM_OBJECT *made = NULL;
    HRESULT result;
    DWORD index;
    if (properties == NULL) return NULL;
    result = class->Methods->SpawnInstance(class, 0, &made);
    if (EXWMI_FAILED(result)) made = NULL;
    for (index = 0; EXWMI_SUCCEEDED(result) && index < properties->Count; index++) {
        WMI_VALUE value;
        value.Kind = VT_EMPTY_;
        result = object->Methods->Get(object, NameAt(properties, index), 0, &value, NULL, NULL);
        if (EXWMI_SUCCEEDED(result) && value.Kind != VT_NULL_) result = made->Methods->Put(made, NameAt(properties, index), 0, &value, 0);
        VariantClear(&value);
    }
    if (EXWMI_SUCCEEDED(result) && (construction = ConstructionOf(made)) != NULL) {
        BSTR server = ExWmiText(object, L"__SERVER"), namespaceName = ExWmiText(object, L"__NAMESPACE");
        if (server != NULL && namespaceName != NULL) construction->Methods->SetServerNamespace(construction, server, namespaceName);
        SysFreeString(server);
        SysFreeString(namespaceName);
        construction->Methods->Release(construction);
    }
    SafeArrayDestroy(properties);
    if (EXWMI_SUCCEEDED(result) || made == NULL) return made;
    made->Methods->Release(made);
    return NULL;
}

/* A class may be written into the database again: nothing of it may be lost. */
static WBEM_OBJECT *MakeWiderCopy(WBEM_OBJECT *class, const ADDED_PROPERTY *added, DWORD count)
{
    WBEM_OBJECT *wider = NULL;
    HRESULT result = class->Methods->Clone(class, &wider);
    DWORD index;
    if (EXWMI_FAILED(result)) return NULL;
    for (index = 0; EXWMI_SUCCEEDED(result) && index < count; index++) result = wider->Methods->Put(wider, added[index].Name, 0, NULL, added[index].Type);
    if (EXWMI_SUCCEEDED(result)) return wider;
    wider->Methods->Release(wider);
    return NULL;
}

BOOL ExwbemIsWide(WBEM_OBJECT *object, const ADDED_PROPERTY *added)
{
    return EXWMI_SUCCEEDED(object->Methods->Get(object, added[0].Name, 0, NULL, NULL, NULL));
}

WBEM_OBJECT *ExwbemMakeWider(WBEM_OBJECT *object, const ADDED_PROPERTY *added, DWORD count)
{
    WBEM_OBJECT *wider, *class;
    if (ExwbemIsWide(object, added)) return NULL;
    if (ExWmiNumber(object, L"__GENUS", 0) == WBEM_GENUS_CLASS_) return MakeWiderCopy(object, added, count);
    class = ExwbemMakeWiderClass(object, added, count);
    if (class == NULL) return NULL;
    wider = ExwbemMakeInstanceLike(class, object);
    class->Methods->Release(class);
    return wider;
}
