/*===========================================================================
  exwmiprv_objects.c -- Windows XP's way of writing a list into a WMI object by
                        its handle, for the objects of Windows 2000's WMI.

  WHY
  ---
  A property of a class or an instance is written by its name (IWbemClassObject::
  Put) or, where it has to be fast, by a number that stands for it, its handle
  (IWbemObjectAccess). Handles do for numbers and texts; for a property that is a
  list there is none (WBEM_E_NOT_SUPPORTED). Windows XP's objects have one more
  interface, of Microsoft's own (_IWmiObject), whose handles do for lists, too.
  Windows XP's provider of the kernel's events (krnlprov.dll) writes the SID of a
  process's user with it, and where an object does not have the interface it
  leaves the SID out without a word: the event that a process has started would
  not tell whose it is.

  HOW IT IS DONE HERE
  -------------------
  An object is asked for an interface through the first entry of its table of
  methods, QueryInterface. Windows 2000's objects have two tables, one for classes
  and one for instances. In the memory of this process, and of no other, their
  first entries lead to AskObject below, which knows the one interface more and
  passes every other question on. The first object a provider gets from the
  service brings the tables (TeachObjects).

  What AskObject answers with stands beside the object it was asked of and holds
  it (LIST_ACCESS). Its methods are
      GetPropertyHandleEx         any property's handle: Windows 2000's own for a
                                  number or a text, one of this file's for a list
      SetArrayPropRangeByHandle   the list, written by the object's own Put
  and those of IWbemObjectAccess, which are the object's. The interface has sixty
  more, for the insides of Windows XP's objects; no provider in this host calls
  one, and they answer E_NOTIMPL.
===========================================================================*/
#include "exwmiprv.h"

__declspec(dllimport) BOOL       WINAPI VirtualProtect(PVOID address, SIZE_T bytes, DWORD protection, PDWORD oldProtection);
__declspec(dllimport) WMI_ARRAY *WINAPI SafeArrayCreateVector(WORD kind, LONG lowestIndex, ULONG count);
__declspec(dllimport) HRESULT    WINAPI VariantClear(WMI_VALUE *value);

#define E_NOTIMPL_TEXT                  "0x80004001"
#define PAGE_EXECUTE_READWRITE_         0x40u
#define CIM_LIST                        0x2000          /* CIM_FLAG_ARRAY, beside the elements' type         */
#define WHOLE_LIST                      1               /* WMIARRAY_FLAG_ALLELEMENTS                         */
#define LIST_HANDLE                     0x7E570000L     /* this file's handles: Windows 2000's look otherwise */
#define LISTS_AT_MOST                   16u

/* _IWmiObject and the part of it that has the handles, _IWmiObjectAccessEx. */
static const EXWMI_GUID kIidWmiObject =         { 0xB308C72B, 0x7FEA, 0x4C98, { 0xA4, 0x59, 0x7F, 0x5F, 0xCC, 0x3E, 0xD3, 0x9F } };
static const EXWMI_GUID kIidWmiObjectAccessEx = { 0x235FE06E, 0x00E6, 0x4990, { 0xA6, 0x24, 0x2D, 0x4D, 0xCD, 0x5E, 0xB6, 0x3A } };

typedef struct _LIST_ACCESS {
    const PVOID  *Methods;                      /* the interface                                             */
    LONG volatile References;
    WBEM_OBJECT  *Object;                       /* the object it belongs to (the thunks below know the place) */
    DWORD         ListCount;
    struct { BSTR Name; LONG CimType; } List[LISTS_AT_MOST];
} LIST_ACCESS;
#define OBJECT_IN_LIST_ACCESS           "8"
_Static_assert(__builtin_offsetof(LIST_ACCESS, Object) == 8, "the thunks read LIST_ACCESS.Object");

/*---------------------------------------------------------------------------
  Lists.
---------------------------------------------------------------------------*/
/* The types whose elements lie in a VARIANT's array as they lie in memory. */
static const struct { LONG CimType; WORD Kind; DWORD Bytes; } kElements[] = {
    { 17, VT_UI1_, 1 },                         /* CIM_UINT8: a SID, any bytes */
    { 2,  VT_I2_,  2 },                         /* CIM_SINT16                  */
    { 3,  VT_I4_,  4 },                         /* CIM_SINT32                  */
    { 19, VT_I4_,  4 },                         /* CIM_UINT32                  */
};
#define ELEMENT_TYPES (sizeof(kElements) / sizeof(kElements[0]))

/* IWbemObjectAccess::GetPropertyHandle of the object itself. */
typedef HRESULT (WINAPI *GET_PROPERTY_HANDLE)(WBEM_OBJECT *self, LPCWSTR name, LONG *cimType, LONG *handle);
#define GET_PROPERTY_HANDLE_ENTRY       27

static HRESULT WINAPI GetPropertyHandleEx(LIST_ACCESS *self, LPCWSTR name, LONG flags, LONG *cimType, LONG *handle)
{
    WBEM_OBJECT *object = self->Object;
    LONG type = 0;
    HRESULT result;
    DWORD index;

    if (name == NULL || handle == NULL || flags != 0) return WBEM_E_INVALID_PARAMETER_;
    result = ((GET_PROPERTY_HANDLE)((const PVOID *)object->Methods)[GET_PROPERTY_HANDLE_ENTRY])(object, name, cimType, handle);
    if (result != WBEM_E_NOT_SUPPORTED_) return result;
    result = object->Methods->Get(object, name, 0, NULL, &type, NULL);
    if (EXWMI_FAILED(result)) return result;
    if ((type & CIM_LIST) == 0) return WBEM_E_NOT_SUPPORTED_;           /* an object in the object */
    for (index = 0; index < self->ListCount; index++) if (lstrcmpiW(self->List[index].Name, name) == 0) break;
    if (index == self->ListCount) {
        if (index == LISTS_AT_MOST) return WBEM_E_OUT_OF_MEMORY_;
        self->List[index].Name = SysAllocString(name);
        if (self->List[index].Name == NULL) return WBEM_E_OUT_OF_MEMORY_;
        self->List[index].CimType = type;
        self->ListCount++;
    }
    if (cimType != NULL) *cimType = type;
    *handle = LIST_HANDLE | (LONG)index;
    return S_OK_;
}

/* The whole list is written, `count` elements, or refused. */
static HRESULT WINAPI SetArrayPropRangeByHandle(LIST_ACCESS *self, LONG handle, LONG flags, ULONG first, ULONG count, ULONG bytes,
                                                const void *elements)
{
    DWORD index = (DWORD)(handle ^ LIST_HANDLE), type;
    WMI_VALUE value;
    HRESULT result;

    if (index >= self->ListCount || (flags & ~WHOLE_LIST) != 0) return WBEM_E_INVALID_PARAMETER_;
    if (flags != WHOLE_LIST || first != 0) return WBEM_E_NOT_SUPPORTED_;
    for (type = 0; type < ELEMENT_TYPES; type++)
        if (kElements[type].CimType == (self->List[index].CimType & ~CIM_LIST)) break;
    if (type == ELEMENT_TYPES) return WBEM_E_NOT_SUPPORTED_;
    if (elements == NULL || bytes / kElements[type].Bytes != count || bytes % kElements[type].Bytes != 0) return WBEM_E_INVALID_PARAMETER_;
    value.Kind = (WORD)(VT_ARRAY_ | kElements[type].Kind);
    value.Array = SafeArrayCreateVector(kElements[type].Kind, 0, count);
    if (value.Array == NULL) return WBEM_E_OUT_OF_MEMORY_;
    for (type = 0; type < bytes; type++) ((BYTE *)value.Array->Data)[type] = ((const BYTE *)elements)[type];
    result = self->Object->Methods->Put(self->Object, self->List[index].Name, 0, &value, 0);
    VariantClear(&value);
    return result;
}

/*---------------------------------------------------------------------------
  The interface.
---------------------------------------------------------------------------*/
static HRESULT WINAPI ListAccessQueryInterface(LIST_ACCESS *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    if (!ExWmiSameGuid(interfaceId, &kIidWmiObject) && !ExWmiSameGuid(interfaceId, &kIidWmiObjectAccessEx))
        return self->Object->Methods->QueryInterface(self->Object, interfaceId, object);
    *object = self;
    InterlockedIncrement(&self->References);
    return S_OK_;
}

static ULONG WINAPI ListAccessAddRef(LIST_ACCESS *self) { return (ULONG)InterlockedIncrement(&self->References); }

static ULONG WINAPI ListAccessRelease(LIST_ACCESS *self)
{
    LONG remaining = InterlockedDecrement(&self->References);
    if (remaining != 0) return (ULONG)remaining;
    while (self->ListCount != 0) SysFreeString(self->List[--self->ListCount].Name);
    self->Object->Methods->Release(self->Object);
    HeapFree(GetProcessHeap(), 0, self);
    return 0;
}

/* A method that is the object's own: called with the object in the place of the
   LIST_ACCESS, through the same entry of its table. */
#define OF_THE_OBJECT(entry) \
__attribute__((naked)) static void OfTheObject##entry(void) \
{ \
    __asm__ __volatile__("movl 4(%esp), %eax\n\t" \
                         "movl " OBJECT_IN_LIST_ACCESS "(%eax), %eax\n\t" \
                         "movl %eax, 4(%esp)\n\t" \
                         "movl (%eax), %ecx\n\t" \
                         "jmp *(4*" #entry ")(%ecx)"); \
}
OF_THE_OBJECT(3)  OF_THE_OBJECT(4)  OF_THE_OBJECT(5)  OF_THE_OBJECT(6)  OF_THE_OBJECT(7)  OF_THE_OBJECT(8)
OF_THE_OBJECT(9)  OF_THE_OBJECT(10) OF_THE_OBJECT(11) OF_THE_OBJECT(12) OF_THE_OBJECT(13) OF_THE_OBJECT(14)
OF_THE_OBJECT(15) OF_THE_OBJECT(16) OF_THE_OBJECT(17) OF_THE_OBJECT(18) OF_THE_OBJECT(19) OF_THE_OBJECT(20)
OF_THE_OBJECT(21) OF_THE_OBJECT(22) OF_THE_OBJECT(23) OF_THE_OBJECT(24) OF_THE_OBJECT(25) OF_THE_OBJECT(26)
OF_THE_OBJECT(27) OF_THE_OBJECT(28) OF_THE_OBJECT(29) OF_THE_OBJECT(30) OF_THE_OBJECT(31) OF_THE_OBJECT(32)
OF_THE_OBJECT(33) OF_THE_OBJECT(34) OF_THE_OBJECT(35) OF_THE_OBJECT(36)

/* A method that is not there: E_NOTIMPL, its arguments (`self` is one) taken off
   the stack as the method would. */
#define NOT_HERE(arguments) \
__attribute__((naked)) static void NotHere##arguments(void) \
{ \
    __asm__ __volatile__("movl $" E_NOTIMPL_TEXT ", %eax\n\tret $(4*" #arguments ")"); \
}
NOT_HERE(1) NOT_HERE(2) NOT_HERE(3) NOT_HERE(4) NOT_HERE(5) NOT_HERE(6) NOT_HERE(7) NOT_HERE(8) NOT_HERE(9)

/* The table, in the order of Windows XP's (fastprox.dll 5.1.2600.5512, 75691650). */
static const PVOID kListAccessMethods[] = {
    (PVOID)ListAccessQueryInterface, (PVOID)ListAccessAddRef, (PVOID)ListAccessRelease,
    /* 3: IWbemClassObject */
    (PVOID)OfTheObject3,  (PVOID)OfTheObject4,  (PVOID)OfTheObject5,  (PVOID)OfTheObject6,  (PVOID)OfTheObject7,
    (PVOID)OfTheObject8,  (PVOID)OfTheObject9,  (PVOID)OfTheObject10, (PVOID)OfTheObject11, (PVOID)OfTheObject12,
    (PVOID)OfTheObject13, (PVOID)OfTheObject14, (PVOID)OfTheObject15, (PVOID)OfTheObject16, (PVOID)OfTheObject17,
    (PVOID)OfTheObject18, (PVOID)OfTheObject19, (PVOID)OfTheObject20, (PVOID)OfTheObject21, (PVOID)OfTheObject22,
    (PVOID)OfTheObject23, (PVOID)OfTheObject24, (PVOID)OfTheObject25, (PVOID)OfTheObject26,
    /* 27: IWbemObjectAccess */
    (PVOID)OfTheObject27, (PVOID)OfTheObject28, (PVOID)OfTheObject29, (PVOID)OfTheObject30, (PVOID)OfTheObject31,
    (PVOID)OfTheObject32, (PVOID)OfTheObject33, (PVOID)OfTheObject34, (PVOID)OfTheObject35, (PVOID)OfTheObject36,
    /* 37: _IWmiObjectAccessEx */
    (PVOID)GetPropertyHandleEx,
    (PVOID)NotHere5,                            /* SetPropByHandle               */
    (PVOID)NotHere5,                            /* GetPropAddrByHandle           */
    (PVOID)NotHere5,                            /* GetArrayPropAddrByHandle      */
    (PVOID)NotHere6,                            /* GetArrayPropInfoByHandle      */
    (PVOID)NotHere7,                            /* GetArrayPropElementByHandle   */
    (PVOID)NotHere6,                            /* SetArrayPropElementByHandle   */
    (PVOID)NotHere4,                            /* RemoveArrayPropElementByHandle */
    (PVOID)NotHere9,                            /* GetArrayPropRangeByHandle     */
    (PVOID)SetArrayPropRangeByHandle,
    (PVOID)NotHere5,                            /* RemoveArrayPropRangeByHandle  */
    (PVOID)NotHere6,                            /* AppendArrayPropRangeByHandle  */
    /* 49: _IWmiObject */
    (PVOID)NotHere9, (PVOID)NotHere7, (PVOID)NotHere8, (PVOID)NotHere8, (PVOID)NotHere9, (PVOID)NotHere9, (PVOID)NotHere9,
    (PVOID)NotHere9, (PVOID)NotHere3, (PVOID)NotHere3, (PVOID)NotHere5, (PVOID)NotHere6, (PVOID)NotHere6, (PVOID)NotHere3,
    (PVOID)NotHere3, (PVOID)NotHere3, (PVOID)NotHere6, (PVOID)NotHere3, (PVOID)NotHere2, (PVOID)NotHere3, (PVOID)NotHere4,
    (PVOID)NotHere4, (PVOID)NotHere5, (PVOID)NotHere1, (PVOID)NotHere3, (PVOID)NotHere2, (PVOID)NotHere1, (PVOID)NotHere3,
    (PVOID)NotHere1, (PVOID)NotHere3, (PVOID)NotHere1, (PVOID)NotHere4, (PVOID)NotHere3, (PVOID)NotHere5, (PVOID)NotHere5,
    (PVOID)NotHere3, (PVOID)NotHere5, (PVOID)NotHere3, (PVOID)NotHere3, (PVOID)NotHere4, (PVOID)NotHere4, (PVOID)NotHere3,
    (PVOID)NotHere3, (PVOID)NotHere4, (PVOID)NotHere2, (PVOID)NotHere5, (PVOID)NotHere5, (PVOID)NotHere7
};
_Static_assert(sizeof(kListAccessMethods) / sizeof(kListAccessMethods[0]) == 97, "_IWmiObject has 97 methods");

/*---------------------------------------------------------------------------
  The objects' tables.
---------------------------------------------------------------------------*/
typedef HRESULT (WINAPI *QUERY_INTERFACE)(WBEM_OBJECT *self, const EXWMI_GUID *interfaceId, PVOID *object);
typedef struct { PVOID *Table; QUERY_INTERFACE QueryInterface; } TAUGHT_TABLE;
static TAUGHT_TABLE      g_taught[4];           /* one for classes, one for instances */
static DWORD volatile    g_taughtCount;
static CRITICAL_SECTION_ g_teaching;

static HRESULT WINAPI AskObject(WBEM_OBJECT *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    const PVOID *table = *(const PVOID *const *)self;
    LIST_ACCESS *access;
    DWORD index;

    if (object == NULL) return E_POINTER_;
    if (!ExWmiSameGuid(interfaceId, &kIidWmiObject) && !ExWmiSameGuid(interfaceId, &kIidWmiObjectAccessEx)) {
        for (index = 0; index < g_taughtCount; index++)
            if (g_taught[index].Table == table) return g_taught[index].QueryInterface(self, interfaceId, object);
        *object = NULL;                                         /* not reached: the entry leads here from those tables alone */
        return E_NOINTERFACE_;
    }
    *object = NULL;
    access = (LIST_ACCESS *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, sizeof(*access));
    if (access == NULL) return E_OUTOFMEMORY_;
    access->Methods = kListAccessMethods;
    access->References = 1;
    access->Object = self;
    self->Methods->AddRef(self);
    *object = access;
    return S_OK_;
}

/* The table of `object` leads to AskObject from now on. (With g_teaching held.) */
static void TeachTable(WBEM_OBJECT *object)
{
    PVOID *table = *(PVOID **)object;
    DWORD protection;
    if (table[0] == (PVOID)AskObject || g_taughtCount == sizeof(g_taught) / sizeof(g_taught[0])) return;
    if (!VirtualProtect(table, sizeof(PVOID), PAGE_EXECUTE_READWRITE_, &protection)) return;
    g_taught[g_taughtCount].Table = table;
    g_taught[g_taughtCount].QueryInterface = (QUERY_INTERFACE)table[0];
    g_taughtCount++;                                            /* known before the first question comes */
    InterlockedExchange((LONG volatile *)table, (LONG)(ULONG_PTR)AskObject);
    VirtualProtect(table, sizeof(PVOID), protection, &protection);
}

void PrepareToTeachObjects(void) { InitializeCriticalSection(g_teaching); }

/* A class the service has given a provider: from it come both tables. */
void TeachObjects(WBEM_OBJECT *object)
{
    static BOOL volatile isDone;
    WBEM_OBJECT *instance = NULL;
    if (isDone || EXWMI_FAILED(object->Methods->SpawnInstance(object, 0, &instance))) return;   /* an instance: the next one */
    EnterCriticalSection(g_teaching);
    TeachTable(object);
    TeachTable(instance);
    LeaveCriticalSection(g_teaching);
    instance->Methods->Release(instance);
    isDone = TRUE;
}
