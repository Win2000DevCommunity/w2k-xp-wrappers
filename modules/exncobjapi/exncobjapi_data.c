/*===========================================================================
  exncobjapi_data.c -- the values of an event: how big each kind is, the copy of an
                       event that goes to the source's thread, and the WMI object that
                       is made of it there.

  Windows XP's library writes an event into a pipe as such a block, and its provider
  ncprov.dll makes the object at the other end. Here the program's own process does
  both (exncobjapi_source.c tells why); the block is still what lies between the
  thread that sends an event and the one that talks to WMI.
===========================================================================*/
#include "excore.h"
#include "exncobjapi.h"

__declspec(dllimport) HRESULT    WINAPI VariantClear(WMI_VALUE *value);
__declspec(dllimport) WMI_ARRAY *WINAPI SafeArrayCreateVector(WORD kind, LONG lowestIndex, ULONG count);
__declspec(dllimport) HRESULT    WINAPI SafeArrayPutElement(WMI_ARRAY *array, LONG *index, PVOID element);
__declspec(dllimport) void       WINAPI VariantInit(WMI_VALUE *value);

#define NUMBER_CHARACTERS       24                      /* 64 bits in decimal, with the sign and the NUL */
#define ALIGNED(bytes)          (((bytes) + 7u) & ~7u)

BOOL ElementBytesOf(LONG type, DWORD *bytes)
{
    LONG element = type & ~CIM_FLAG_ARRAY_;
    BOOL isArray = (type & CIM_FLAG_ARRAY_) != 0;
    *bytes = 0;
    switch (element) {
    case CIM_SINT8_: case CIM_UINT8_: *bytes = 1; return TRUE;
    /* Windows XP's library takes 4 bytes for each of these also out of a list, but its provider
       reads the list as one of 16-bit numbers: that is what they are */
    case CIM_SINT16_: case CIM_UINT16_: case CIM_CHAR16_: case CIM_BOOLEAN_: *bytes = 2; return TRUE;
    case CIM_SINT32_: case CIM_UINT32_: case CIM_REAL32_: *bytes = 4; return TRUE;
    case CIM_REAL64_: case CIM_SINT64_: case CIM_UINT64_: *bytes = 8; return TRUE;
    case CIM_OBJECT_: case CIM_WMI_OBJECT_: return !isArray;
    /* the numbers Windows XP's library refuses; whatever else there is counts as a text */
    case 6: case 7: case 9: case 10: case 12: case 14: case 15: return FALSE;
    default: return element >= 0 && element < CIM_WMI_OBJECT_;
    }
}

static BOOL IsNested(LONG type)     { return type == CIM_OBJECT_; }
static BOOL IsWmiObject(LONG type)  { return type == CIM_WMI_OBJECT_; }

/*---------------------------------------------------------------------------
  Copies.
---------------------------------------------------------------------------*/
void ReleaseValue(PROPERTY *property)
{
    if (property->HasValue && IsNested(property->Type)) ReleaseEventData((EVENT_DATA *)property->Value);
    else if (property->HasValue && IsWmiObject(property->Type)) ReleaseUnknown(*(PVOID *)property->Value);
    if (!property->HasValue || !IsNested(property->Type)) Give(property->Value);
    property->Value = NULL;
    property->HasValue = FALSE;
    property->Count = property->Bytes = 0;
}

/* What a block holds that is not only bytes: one more reference to it, or one less. */
static void ForEachObject(const EVENT_DATA *data, BOOL isHeld)
{
    DWORD index;
    for (index = 0; index < data->PropertyCount; index++) {
        const DATA_PROPERTY *property = &data->Property[index];
        const BYTE *value = (const BYTE *)data + property->Value;
        if (property->Value == 0) continue;
        if (IsNested(property->Type)) {
            ForEachObject((const EVENT_DATA *)value, isHeld);
        } else if (IsWmiObject(property->Type)) {
            COM_UNKNOWN *object = *(COM_UNKNOWN *const *)value;
            if (isHeld) object->Methods->AddRef(object);
            else object->Methods->Release(object);
        }
    }
}

EVENT_DATA *MakeEventData(LPCWSTR className, const PROPERTY *properties, DWORD count)
{
    DWORD bytes = ALIGNED(sizeof(EVENT_DATA) + count * sizeof(DATA_PROPERTY)), place = bytes, index;
    EVENT_DATA *data;
    bytes += ALIGNED(TextBytes(className));
    for (index = 0; index < count; index++) {
        bytes += ALIGNED(TextBytes(properties[index].Name));
        if (properties[index].HasValue) bytes += ALIGNED(properties[index].Bytes) + ALIGNED(1);     /* an empty list has a place, too */
    }
    data = (EVENT_DATA *)Take(bytes);
    if (data == NULL) return NULL;
    data->Bytes = bytes;
    data->PropertyCount = count;
    data->ClassName = place;
    CopyBytes((BYTE *)data + place, className, TextBytes(className));
    place += ALIGNED(TextBytes(className));
    for (index = 0; index < count; index++) {
        const PROPERTY *from = &properties[index];
        DATA_PROPERTY *to = &data->Property[index];
        to->Type = from->Type;
        to->Name = place;
        CopyBytes((BYTE *)data + place, from->Name, TextBytes(from->Name));
        place += ALIGNED(TextBytes(from->Name));
        if (!from->HasValue) continue;
        to->Value = place;
        to->Count = from->Count;
        to->Bytes = from->Bytes;
        CopyBytes((BYTE *)data + place, from->Value, from->Bytes);
        place += ALIGNED(from->Bytes) + ALIGNED(1);
    }
    ForEachObject(data, TRUE);
    return data;
}

EVENT_DATA *CopyEventData(const EVENT_DATA *data)
{
    EVENT_DATA *copy = (EVENT_DATA *)Take(data->Bytes);
    if (copy == NULL) return NULL;
    CopyBytes(copy, data, data->Bytes);
    copy->Next = NULL;
    ForEachObject(copy, TRUE);
    return copy;
}

void ReleaseEventData(EVENT_DATA *data)
{
    if (data == NULL) return;
    ForEachObject(data, FALSE);
    Give(data);
}

/*---------------------------------------------------------------------------
  Values for WMI.
---------------------------------------------------------------------------*/
/* The kind of VARIANT WMI takes for a value: 8 bits with a sign and everything of 16 bits
   go as numbers with a sign that have room for them, 64 bits as a text. */
static WORD KindFor(LONG type)
{
    switch (type & ~CIM_FLAG_ARRAY_) {
    case CIM_UINT8_: return VT_UI1_;
    case CIM_SINT8_: case CIM_SINT16_: case CIM_CHAR16_: return VT_I2_;
    case CIM_UINT16_: case CIM_SINT32_: case CIM_UINT32_: return VT_I4_;
    case CIM_REAL32_: return VT_R4_;
    case CIM_REAL64_: return VT_R8_;
    case CIM_BOOLEAN_: return VT_BOOL_;
    default: return VT_BSTR_;
    }
}

static BSTR TextOfNumber(LONG type, const BYTE *number)
{
    WCHAR text[NUMBER_CHARACTERS];
    /* a 64-bit number is passed like two arguments of 32 bits, the low half first; the text gets no end */
    INT length = ExCoreFormatW(text, NUMBER_CHARACTERS - 1, (type & ~CIM_FLAG_ARRAY_) == CIM_SINT64_ ? L"%I64d" : L"%I64u", (CHAR *)number);
    if (length < 0) return NULL;
    text[length] = 0;
    return SysAllocString(text);
}

/* One element. `value` is its union's place in a VARIANT, with 8 bytes; a text in it is the
   caller's to free. */
static HRESULT ConvertElement(LONG type, const BYTE *element, PVOID value)
{
    WORD kind = KindFor(type);
    DWORD number = 0, bytes;
    ElementBytesOf(type, &bytes);
    if (bytes != 0) CopyBytes(&number, element, bytes < sizeof(number) ? bytes : sizeof(number));
    switch (kind) {
    case VT_UI1_:  *(BYTE *)value = (BYTE)number; break;
    case VT_I2_:   *(short *)value = (type & ~CIM_FLAG_ARRAY_) == CIM_SINT8_ ? (short)(signed char)number : (short)number; break;
    case VT_I4_:   *(LONG *)value = (type & ~CIM_FLAG_ARRAY_) == CIM_UINT16_ ? (LONG)(WORD)number : (LONG)number; break;
    case VT_R4_:   *(DWORD *)value = number; break;
    case VT_R8_:   CopyBytes(value, element, 8); break;
    case VT_BOOL_: *(short *)value = number != 0 ? -1 : 0; break;
    default:
        *(BSTR *)value = bytes != 0 ? TextOfNumber(type, element) : SysAllocString((LPCWSTR)element);
        if (*(BSTR *)value == NULL) return E_OUTOFMEMORY_;
    }
    return S_OK_;
}

static HRESULT ConvertList(const DATA_PROPERTY *property, const BYTE *elements, WMI_VALUE *value)
{
    WORD kind = KindFor(property->Type);
    WMI_ARRAY *array = SafeArrayCreateVector(kind, 0, property->Count);
    DWORD bytes;
    LONG index;
    if (array == NULL) return E_OUTOFMEMORY_;
    value->Kind = (WORD)(VT_ARRAY_ | kind);                     /* from here on VariantClear frees it */
    value->Array = array;
    ElementBytesOf(property->Type, &bytes);
    for (index = 0; index < (LONG)property->Count; index++) {
        WMI_VALUE element;
        HRESULT result;
        VariantInit(&element);
        result = ConvertElement(property->Type, elements, &element.Number);
        if (EXWMI_FAILED(result)) return result;
        element.Kind = kind;
        result = SafeArrayPutElement(array, &index, kind == VT_BSTR_ ? (PVOID)element.Text : (PVOID)&element.Number);
        elements += bytes != 0 ? bytes : TextBytes((LPCWSTR)elements);
        VariantClear(&element);
        if (EXWMI_FAILED(result)) return result;
    }
    return S_OK_;
}

static HRESULT ConvertNested(WBEM_SERVICES *services, const EVENT_DATA *nested, WMI_VALUE *value)
{
    WBEM_OBJECT *definition, *instance;
    HRESULT result = TakeDefinition(services, ClassOfData(nested), &definition);
    if (EXWMI_FAILED(result)) return result;
    result = MakeInstance(services, definition, nested, &instance);
    ReleaseUnknown(definition);
    if (EXWMI_FAILED(result)) return result;
    value->Kind = VT_UNKNOWN_;
    value->Object = instance;
    return S_OK_;
}

/* The property's value; without one a VT_NULL. The caller's to clear. */
static HRESULT ConvertProperty(WBEM_SERVICES *services, const EVENT_DATA *data, const DATA_PROPERTY *property, WMI_VALUE *value)
{
    const BYTE *bytes = (const BYTE *)data + property->Value;
    HRESULT result;
    VariantInit(value);
    if (property->Value == 0) {
        value->Kind = VT_NULL_;
        return S_OK_;
    }
    if ((property->Type & CIM_FLAG_ARRAY_) != 0) return ConvertList(property, bytes, value);
    if (IsNested(property->Type)) return ConvertNested(services, (const EVENT_DATA *)bytes, value);
    if (IsWmiObject(property->Type)) {
        value->Object = *(PVOID const *)bytes;
        ((COM_UNKNOWN *)value->Object)->Methods->AddRef((COM_UNKNOWN *)value->Object);
        value->Kind = VT_UNKNOWN_;
        return S_OK_;
    }
    result = ConvertElement(property->Type, bytes, &value->Number);
    if (EXWMI_SUCCEEDED(result)) value->Kind = KindFor(property->Type);
    return result;
}

HRESULT TakeDefinition(WBEM_SERVICES *services, LPCWSTR className, WBEM_OBJECT **definition)
{
    BSTR path = SysAllocString(className);
    HRESULT result = path != NULL ? services->Methods->GetObject(services, path, 0, NULL, (PVOID *)definition, NULL) : E_OUTOFMEMORY_;
    SysFreeString(path);
    return result;
}

HRESULT MakeInstance(WBEM_SERVICES *services, WBEM_OBJECT *definition, const EVENT_DATA *data, WBEM_OBJECT **instance)
{
    DWORD index;
    HRESULT result = definition->Methods->SpawnInstance(definition, 0, instance);
    if (EXWMI_FAILED(result)) return result;
    for (index = 0; index < data->PropertyCount; index++) {
        const DATA_PROPERTY *property = &data->Property[index];
        WMI_VALUE value;
        if (EXWMI_SUCCEEDED(ConvertProperty(services, data, property, &value)))
            (*instance)->Methods->Put(*instance, (LPCWSTR)((const BYTE *)data + property->Name), 0, &value, 0);
        VariantClear(&value);
    }
    return S_OK_;
}
