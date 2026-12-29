/*===========================================================================
  exwmiprv_objects.c -- the inner side of a WMI object as Windows XP's providers
                        know it, for the objects of Windows 2000's WMI: lists
                        written by a handle, and an object taken apart and put
                        together again.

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

  Windows XP's forwarding of events (fwdprov.dll, wmimsg.dll) sends the class of
  an event to another computer once, and from then on only what makes the one event
  different from the next. For that it asks the same interface for an object's parts
  -- where it comes from ("decoration"), its class, its values --, and has it put
  them together on the other side.

  HOW IT IS DONE HERE
  -------------------
  An object is asked for an interface through the first entry of its table of
  methods, QueryInterface. Windows 2000's objects have two tables, one for classes
  and one for instances. In the memory of this process, and of no other, their
  first entries lead to AskObject below, which knows the one interface more and
  passes every other question on. The first object a provider gets from the
  service brings the tables (TeachObjects).

  What AskObject answers with stands beside the object it was asked of and holds
  it (INNER_OBJECT). Its methods are
      those of IWbemObjectAccess  the object's
      GetPropertyHandleEx         any property's handle: Windows 2000's own for a
                                  number or a text, one of this file's for a list
      SetArrayPropRangeByHandle   the list, written by the object's own Put
      thirteen for the object's   those of the interface Windows 2000's objects have
      memory and its parts        for it, IWbemObjectInternals. What differs is whose
                                  the memory is that is handed over: Windows XP takes
                                  it from COM's allocator, Windows 2000's wbemcomn.dll
                                  from a heap of its own; and its SetObjectParts
                                  forgets the memory the object had. So the parts are
                                  kept until the class comes (MergeClassPart), and the
                                  object gets all of it in one piece.
  The interface has forty-five more, for the insides of Windows XP's objects; no
  provider in this host calls one, and they answer E_NOTIMPL.
===========================================================================*/
#include "exwmiprv.h"
#include "exwmiprv_objectblock.h"

__declspec(dllimport) BOOL       WINAPI VirtualProtect(PVOID address, SIZE_T bytes, DWORD protection, PDWORD oldProtection);
__declspec(dllimport) WMI_ARRAY *WINAPI SafeArrayCreateVector(WORD kind, LONG lowestIndex, ULONG count);
__declspec(dllimport) HRESULT    WINAPI VariantClear(WMI_VALUE *value);
__declspec(dllimport) void       WINAPI CoTaskMemFree(PVOID memory);
__declspec(dllimport) HMODULE    WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) FARPROC    WINAPI GetProcAddress(HMODULE module, LPCSTR name);

#define E_NOTIMPL_TEXT                  "0x80004001"
#define PAGE_EXECUTE_READWRITE_         0x40u
#define CIM_LIST                        0x2000          /* CIM_FLAG_ARRAY, beside the elements' type         */
#define WHOLE_LIST                      1               /* WMIARRAY_FLAG_ALLELEMENTS                         */
#define LIST_HANDLE                     0x7E570000L     /* this file's handles: Windows 2000's look otherwise */
#define LISTS_AT_MOST                   512u

/* _IWmiObject and the part of it that has the handles, _IWmiObjectAccessEx. */
static const EXWMI_GUID kIidWmiObject =         { 0xB308C72B, 0x7FEA, 0x4C98, { 0xA4, 0x59, 0x7F, 0x5F, 0xCC, 0x3E, 0xD3, 0x9F } };
static const EXWMI_GUID kIidWmiObjectAccessEx = { 0x235FE06E, 0x00E6, 0x4990, { 0xA6, 0x24, 0x2D, 0x4D, 0xCD, 0x5E, 0xB6, 0x3A } };

/* IWbemObjectInternals of Windows 2000's objects, whose methods from QueryPartInfo on
   Windows XP's interface has, too. */
static const EXWMI_GUID kIidObjectInternals =   { 0x7A7EC9AE, 0x11D6, 0x11D2, { 0xB5, 0xF9, 0x00, 0x10, 0x4B, 0x70, 0x3E, 0xFD } };
typedef struct _OBJECT_INTERNALS OBJECT_INTERNALS;
typedef struct {
    EXWMI_UNKNOWN_METHODS(OBJECT_INTERNALS);
    HRESULT (WINAPI *QueryPartInfo)(OBJECT_INTERNALS *self, DWORD *parts);
    HRESULT (WINAPI *SetObjectMemory)(OBJECT_INTERNALS *self, PVOID memory, DWORD bytes);
    HRESULT (WINAPI *GetObjectMemory)(OBJECT_INTERNALS *self, PVOID memory, DWORD bytes, DWORD *needed);
    HRESULT (WINAPI *SetObjectParts)(OBJECT_INTERNALS *self, PVOID memory, DWORD bytes, DWORD parts);
    HRESULT (WINAPI *GetObjectParts)(OBJECT_INTERNALS *self, PVOID memory, DWORD bytes, DWORD parts, DWORD *needed);
    HRESULT (WINAPI *StripClassPart)(OBJECT_INTERNALS *self);
    HRESULT (WINAPI *SetClassPart)(OBJECT_INTERNALS *self, PVOID memory, DWORD bytes);
    HRESULT (WINAPI *MergeClassPart)(OBJECT_INTERNALS *self, WBEM_OBJECT *ofTheClass);
    HRESULT (WINAPI *IsObjectInstance)(OBJECT_INTERNALS *self);
    HRESULT (WINAPI *SetDecoration)(OBJECT_INTERNALS *self, LPCWSTR server, LPCWSTR namespaceName);
    HRESULT (WINAPI *RemoveDecoration)(OBJECT_INTERNALS *self);
    HRESULT (WINAPI *CompareClassParts)(OBJECT_INTERNALS *self, WBEM_OBJECT *other, LONG flags);
    HRESULT (WINAPI *ClearWriteOnlyProperties)(OBJECT_INTERNALS *self);
} OBJECT_INTERNALS_METHODS;
struct _OBJECT_INTERNALS { const OBJECT_INTERNALS_METHODS *Methods; };
#define PART_DECORATION                 1u
#define PART_VALUES                     2u              /* of an instance                                    */
#define PART_CLASS                      4u
#define WBEM_E_INVALID_OPERATION__      ((HRESULT)0x80041016L)
#define WBEM_E_BUFFER_TOO_SMALL__       ((HRESULT)0x8004103CL)

static CRITICAL_SECTION_ g_teaching;            /* what is known of all objects: their tables, their lists   */

typedef struct _INNER_OBJECT {
    const PVOID  *Methods;                      /* the interface                                             */
    LONG volatile References;
    WBEM_OBJECT  *Object;                       /* the object it belongs to, and its own inner interface: */
    OBJECT_INTERNALS *Internals;                /* the thunks below know the places of both               */
    BYTE         *Parts;                        /* its decoration and values, waiting for the class          */
    DWORD         PartBytes;
} INNER_OBJECT;
#define OBJECT_IN_INNER                 "8"
#define INTERNALS_IN_INNER              "12"
_Static_assert(__builtin_offsetof(INNER_OBJECT, Object) == 8, "the thunks read INNER_OBJECT.Object");
_Static_assert(__builtin_offsetof(INNER_OBJECT, Internals) == 12, "the thunks read INNER_OBJECT.Internals");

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

/* The lists that have been asked for. A handle from one object does for every other one with
   the property -- a provider asks the class once, and writes into each instance --, so they
   are the same for all; there are as many as the providers know names. An entry stays as it
   is from the moment it is counted. */
static struct { BSTR Name; LONG CimType; } g_lists[LISTS_AT_MOST];
static DWORD volatile g_listCount;

static HRESULT HandleOfList(LPCWSTR name, LONG cimType, LONG *handle)
{
    HRESULT result = S_OK_;
    DWORD index;
    EnterCriticalSection(g_teaching);
    for (index = 0; index < g_listCount; index++)
        if (g_lists[index].CimType == cimType && ExWmiSameName(g_lists[index].Name, name)) break;
    if (index == LISTS_AT_MOST) {
        result = WBEM_E_OUT_OF_MEMORY_;
    } else if (index == g_listCount) {
        g_lists[index].CimType = cimType;
        g_lists[index].Name = SysAllocString(name);
        if (g_lists[index].Name != NULL) g_listCount++; else result = WBEM_E_OUT_OF_MEMORY_;
    }
    LeaveCriticalSection(g_teaching);
    if (EXWMI_SUCCEEDED(result)) *handle = LIST_HANDLE | (LONG)index;
    return result;
}

/* IWbemObjectAccess::GetPropertyHandle of the object itself. */
typedef HRESULT (WINAPI *GET_PROPERTY_HANDLE)(WBEM_OBJECT *self, LPCWSTR name, LONG *cimType, LONG *handle);
#define GET_PROPERTY_HANDLE_ENTRY       27

static HRESULT WINAPI GetPropertyHandleEx(INNER_OBJECT *self, LPCWSTR name, LONG flags, LONG *cimType, LONG *handle)
{
    WBEM_OBJECT *object = self->Object;
    LONG type = 0;
    HRESULT result;

    if (name == NULL || handle == NULL || flags != 0) return WBEM_E_INVALID_PARAMETER_;
    result = ((GET_PROPERTY_HANDLE)((const PVOID *)object->Methods)[GET_PROPERTY_HANDLE_ENTRY])(object, name, cimType, handle);
    if (result != WBEM_E_NOT_SUPPORTED_) return result;
    result = object->Methods->Get(object, name, 0, NULL, &type, NULL);
    if (EXWMI_FAILED(result)) return result;
    if ((type & CIM_LIST) == 0) return WBEM_E_NOT_SUPPORTED_;           /* an object in the object */
    if (cimType != NULL) *cimType = type;
    return HandleOfList(name, type, handle);
}

/* The whole list is written, `count` elements, or refused. */
static HRESULT WINAPI SetArrayPropRangeByHandle(INNER_OBJECT *self, LONG handle, LONG flags, ULONG first, ULONG count, ULONG bytes,
                                                const void *elements)
{
    DWORD index = (DWORD)(handle ^ LIST_HANDLE), type;
    WMI_VALUE value;
    HRESULT result;

    if (index >= g_listCount || (flags & ~WHOLE_LIST) != 0) return WBEM_E_INVALID_PARAMETER_;
    if (flags != WHOLE_LIST || first != 0) return WBEM_E_NOT_SUPPORTED_;
    for (type = 0; type < ELEMENT_TYPES; type++)
        if (kElements[type].CimType == (g_lists[index].CimType & ~CIM_LIST)) break;
    if (type == ELEMENT_TYPES) return WBEM_E_NOT_SUPPORTED_;
    if (elements == NULL || bytes / kElements[type].Bytes != count || bytes % kElements[type].Bytes != 0) return WBEM_E_INVALID_PARAMETER_;
    value.Kind = (WORD)(VT_ARRAY_ | kElements[type].Kind);
    value.Array = SafeArrayCreateVector(kElements[type].Kind, 0, count);
    if (value.Array == NULL) return WBEM_E_OUT_OF_MEMORY_;
    for (type = 0; type < bytes; type++) ((BYTE *)value.Array->Data)[type] = ((const BYTE *)elements)[type];
    result = self->Object->Methods->Put(self->Object, g_lists[index].Name, 0, &value, 0);
    VariantClear(&value);
    return result;
}

/*---------------------------------------------------------------------------
  The object's memory.
---------------------------------------------------------------------------*/
/* CWin32DefaultArena of Windows 2000's wbemcomn.dll, where its objects free their memory. */
typedef PVOID (__cdecl *ARENA_ALLOCATE)(ULONG bytes);
typedef int   (__cdecl *ARENA_FREE)(PVOID memory);
static FARPROC Arena(LPCSTR name)
{
    HMODULE common = GetModuleHandleW(L"wbemcomn.dll");
    return common != NULL ? GetProcAddress(common, name) : NULL;
}
static PVOID ArenaAllocate(DWORD bytes)
{
    ARENA_ALLOCATE allocate = (ARENA_ALLOCATE)Arena("?WbemMemAlloc@CWin32DefaultArena@@SAPAXK@Z");
    return allocate != NULL ? allocate(bytes) : NULL;
}
static void ArenaFree(PVOID memory)
{
    ARENA_FREE give = (ARENA_FREE)Arena("?WbemMemFree@CWin32DefaultArena@@SAHPAX@Z");
    if (give != NULL) give(memory);
}

static void CopyBytes(BYTE *to, const BYTE *from, DWORD bytes) { while (bytes-- != 0) *to++ = *from++; }

/* The object gets `memory`, of the arena, as its own. */
static HRESULT TakeMemory(INNER_OBJECT *self, BYTE *memory, DWORD bytes)
{
    HRESULT result = self->Internals->Methods->SetObjectMemory(self->Internals, memory, bytes);
    if (EXWMI_FAILED(result)) ArenaFree(memory);
    return result;
}

/* `memory` is the object's from now on, unless this fails. */
static HRESULT WINAPI SetObjectMemory(INNER_OBJECT *self, PVOID memory, DWORD bytes)
{
    BYTE *copy;
    HRESULT result;
    if (memory == NULL || bytes == 0) return WBEM_E_INVALID_PARAMETER_;
    copy = (BYTE *)ArenaAllocate(bytes);
    if (copy == NULL) return WBEM_E_OUT_OF_MEMORY_;
    CopyBytes(copy, (const BYTE *)memory, bytes);
    result = TakeMemory(self, copy, bytes);
    if (EXWMI_SUCCEEDED(result)) CoTaskMemFree(memory);
    return result;
}

static HRESULT WINAPI SetObjectParts(INNER_OBJECT *self, PVOID memory, DWORD bytes, DWORD parts)
{
    if (memory == NULL) return WBEM_E_INVALID_PARAMETER_;
    if ((parts & PART_DECORATION) == 0) return WBEM_E_INVALID_OPERATION__;
    if (parts == (PART_DECORATION | PART_CLASS | PART_VALUES)) return SetObjectMemory(self, memory, bytes);
    if (parts != (PART_DECORATION | PART_VALUES)) return WBEM_E_NOT_SUPPORTED_;
    CoTaskMemFree(self->Parts);
    self->Parts = (BYTE *)memory;
    self->PartBytes = bytes;
    return S_OK_;
}

/* The object is its parts and the class of `ofTheClass`, an instance. The parts may have come
   from another computer: Windows 2000's object gets them only when it can read them. */
static HRESULT PutTogether(INNER_OBJECT *self, OBJECT_INTERNALS *ofTheClass)
{
    DWORD decorationBytes = DecorationBytes(self->Parts, self->PartBytes), classBytes = 0;
    BYTE *memory;
    HRESULT result = ofTheClass->Methods->GetObjectParts(ofTheClass, NULL, 0, PART_CLASS, &classBytes);
    if (result != WBEM_E_BUFFER_TOO_SMALL__) return EXWMI_FAILED(result) ? result : WBEM_E_INVALID_OPERATION__;
    if (decorationBytes == 0 || classBytes > OBJECT_BYTES_AT_MOST || self->PartBytes > OBJECT_BYTES_AT_MOST) return WBEM_E_INVALID_OBJECT_;
    memory = (BYTE *)ArenaAllocate(self->PartBytes + classBytes);
    if (memory == NULL) return WBEM_E_OUT_OF_MEMORY_;
    CopyBytes(memory, self->Parts, decorationBytes);
    result = ofTheClass->Methods->GetObjectParts(ofTheClass, memory + decorationBytes, classBytes, PART_CLASS, &classBytes);
    if (EXWMI_FAILED(result)) {
        ArenaFree(memory);
        return result;
    }
    CopyBytes(memory + decorationBytes + classBytes, self->Parts + decorationBytes, self->PartBytes - decorationBytes);
    if (!IsObjectBlock(memory, self->PartBytes + classBytes)) {
        ArenaFree(memory);
        return WBEM_E_INVALID_OBJECT_;
    }
    return TakeMemory(self, memory, self->PartBytes + classBytes);
}

static HRESULT WINAPI MergeClassPart(INNER_OBJECT *self, WBEM_OBJECT *ofTheClass)
{
    OBJECT_INTERNALS *internals;
    HRESULT result;
    if (ofTheClass == NULL) return WBEM_E_INVALID_PARAMETER_;
    if (self->Parts == NULL) return self->Internals->Methods->MergeClassPart(self->Internals, ofTheClass);
    result = ofTheClass->Methods->QueryInterface(ofTheClass, &kIidObjectInternals, (PVOID *)&internals);
    if (EXWMI_FAILED(result)) return result;
    result = PutTogether(self, internals);
    internals->Methods->Release(internals);
    if (EXWMI_FAILED(result)) return result;
    CoTaskMemFree(self->Parts);
    self->Parts = NULL;
    return S_OK_;
}

/*---------------------------------------------------------------------------
  The interface.
---------------------------------------------------------------------------*/
static HRESULT WINAPI InnerQueryInterface(INNER_OBJECT *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    if (!ExWmiSameGuid(interfaceId, &kIidWmiObject) && !ExWmiSameGuid(interfaceId, &kIidWmiObjectAccessEx))
        return self->Object->Methods->QueryInterface(self->Object, interfaceId, object);
    *object = self;
    InterlockedIncrement(&self->References);
    return S_OK_;
}

static ULONG WINAPI InnerAddRef(INNER_OBJECT *self) { return (ULONG)InterlockedIncrement(&self->References); }

static ULONG WINAPI InnerRelease(INNER_OBJECT *self)
{
    LONG remaining = InterlockedDecrement(&self->References);
    if (remaining != 0) return (ULONG)remaining;
    CoTaskMemFree(self->Parts);
    self->Internals->Methods->Release(self->Internals);
    self->Object->Methods->Release(self->Object);
    HeapFree(GetProcessHeap(), 0, self);
    return 0;
}

/* A method that is the object's own: called with the object, or its own inner interface, in
   the place of the INNER_OBJECT, through an entry of its table. */
#define OF_ANOTHER(name, place, entry) \
__attribute__((naked)) static void name##entry(void) \
{ \
    __asm__ __volatile__("movl 4(%esp), %eax\n\t" \
                         "movl " place "(%eax), %eax\n\t" \
                         "movl %eax, 4(%esp)\n\t" \
                         "movl (%eax), %ecx\n\t" \
                         "jmp *(4*" #entry ")(%ecx)"); \
}
#define OF_THE_OBJECT(entry)            OF_ANOTHER(OfTheObject, OBJECT_IN_INNER, entry)
#define OF_THE_INTERNALS(entry)         OF_ANOTHER(OfTheInternals, INTERNALS_IN_INNER, entry)
OF_THE_OBJECT(3)  OF_THE_OBJECT(4)  OF_THE_OBJECT(5)  OF_THE_OBJECT(6)  OF_THE_OBJECT(7)  OF_THE_OBJECT(8)
OF_THE_OBJECT(9)  OF_THE_OBJECT(10) OF_THE_OBJECT(11) OF_THE_OBJECT(12) OF_THE_OBJECT(13) OF_THE_OBJECT(14)
OF_THE_OBJECT(15) OF_THE_OBJECT(16) OF_THE_OBJECT(17) OF_THE_OBJECT(18) OF_THE_OBJECT(19) OF_THE_OBJECT(20)
OF_THE_OBJECT(21) OF_THE_OBJECT(22) OF_THE_OBJECT(23) OF_THE_OBJECT(24) OF_THE_OBJECT(25) OF_THE_OBJECT(26)
OF_THE_OBJECT(27) OF_THE_OBJECT(28) OF_THE_OBJECT(29) OF_THE_OBJECT(30) OF_THE_OBJECT(31) OF_THE_OBJECT(32)
OF_THE_OBJECT(33) OF_THE_OBJECT(34) OF_THE_OBJECT(35) OF_THE_OBJECT(36)
OF_THE_INTERNALS(3)  OF_THE_INTERNALS(5)  OF_THE_INTERNALS(7)  OF_THE_INTERNALS(8) OF_THE_INTERNALS(9)
OF_THE_INTERNALS(11) OF_THE_INTERNALS(12) OF_THE_INTERNALS(13) OF_THE_INTERNALS(14) OF_THE_INTERNALS(15)

/* A method that is not there: E_NOTIMPL, its arguments (`self` is one) taken off
   the stack as the method would. */
#define NOT_HERE(arguments) \
__attribute__((naked)) static void NotHere##arguments(void) \
{ \
    __asm__ __volatile__("movl $" E_NOTIMPL_TEXT ", %eax\n\tret $(4*" #arguments ")"); \
}
NOT_HERE(2) NOT_HERE(3) NOT_HERE(4) NOT_HERE(5) NOT_HERE(6) NOT_HERE(7) NOT_HERE(8) NOT_HERE(9)

/* The table, in the order of Windows XP's (fastprox.dll 5.1.2600.5512, 75691650). */
static const PVOID kInnerMethods[] = {
    (PVOID)InnerQueryInterface, (PVOID)InnerAddRef, (PVOID)InnerRelease,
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
    (PVOID)NotHere3, (PVOID)NotHere3, (PVOID)NotHere6, (PVOID)NotHere3,
    /* 67: ... of it, IWbemObjectInternals */
    (PVOID)OfTheInternals3,                     /* QueryPartInfo                 */
    (PVOID)SetObjectMemory,
    (PVOID)OfTheInternals5,                     /* GetObjectMemory               */
    (PVOID)SetObjectParts,
    (PVOID)OfTheInternals7,                     /* GetObjectParts                */
    (PVOID)OfTheInternals8,                     /* StripClassPart                */
    (PVOID)OfTheInternals9,                     /* SetClassPart                  */
    (PVOID)MergeClassPart,
    (PVOID)OfTheInternals11,                    /* IsObjectInstance              */
    (PVOID)OfTheInternals12,                    /* SetDecoration                 */
    (PVOID)OfTheInternals13,                    /* RemoveDecoration              */
    (PVOID)OfTheInternals14,                    /* CompareClassParts             */
    (PVOID)OfTheInternals15,                    /* ClearWriteOnlyProperties      */
    /* 80 */
    (PVOID)NotHere4, (PVOID)NotHere3, (PVOID)NotHere5, (PVOID)NotHere5, (PVOID)NotHere3, (PVOID)NotHere5,
    (PVOID)NotHere3, (PVOID)NotHere3, (PVOID)NotHere4, (PVOID)NotHere4, (PVOID)NotHere3, (PVOID)NotHere3, (PVOID)NotHere4,
    (PVOID)NotHere2, (PVOID)NotHere5, (PVOID)NotHere5, (PVOID)NotHere7
};
_Static_assert(sizeof(kInnerMethods) / sizeof(kInnerMethods[0]) == 97, "_IWmiObject has 97 methods");

/*---------------------------------------------------------------------------
  The objects' tables.
---------------------------------------------------------------------------*/
typedef HRESULT (WINAPI *QUERY_INTERFACE)(WBEM_OBJECT *self, const EXWMI_GUID *interfaceId, PVOID *object);
typedef struct { PVOID *Table; QUERY_INTERFACE QueryInterface; } TAUGHT_TABLE;
static TAUGHT_TABLE      g_taught[4];           /* one for classes, one for instances */
static DWORD volatile    g_taughtCount;

static HRESULT WINAPI AskObject(WBEM_OBJECT *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    const PVOID *table = *(const PVOID *const *)self;
    INNER_OBJECT *inner;
    HRESULT result;
    DWORD index;

    if (object == NULL) return E_POINTER_;
    if (!ExWmiSameGuid(interfaceId, &kIidWmiObject) && !ExWmiSameGuid(interfaceId, &kIidWmiObjectAccessEx)) {
        for (index = 0; index < g_taughtCount; index++)
            if (g_taught[index].Table == table) return g_taught[index].QueryInterface(self, interfaceId, object);
        *object = NULL;                                         /* not reached: the entry leads here from those tables alone */
        return E_NOINTERFACE_;
    }
    *object = NULL;
    inner = (INNER_OBJECT *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, sizeof(*inner));
    if (inner == NULL) return E_OUTOFMEMORY_;
    result = AskObject(self, &kIidObjectInternals, (PVOID *)&inner->Internals);
    if (EXWMI_FAILED(result)) {
        HeapFree(GetProcessHeap(), 0, inner);
        return result;
    }
    inner->Methods = kInnerMethods;
    inner->References = 1;
    inner->Object = self;
    self->Methods->AddRef(self);
    *object = inner;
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
