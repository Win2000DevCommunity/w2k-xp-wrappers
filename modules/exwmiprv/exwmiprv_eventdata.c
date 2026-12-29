/*===========================================================================
  exwmiprv_eventdata.c -- an event as it comes out of a program's pipe
                          (include/exwmipipe.h), made into an object of WMI's.

  The host is the system, the program need not be: a block is looked at from end to end
  before anything in it is used. Every part must lie in it, behind the one before (if two
  properties could share an object, and this one's again, a block of some hundred bytes
  would be an event without end), and every text must end in it; a list has as many
  elements as it says; an object of WMI's is one that COM carries whole (a reference
  could name any class, whose DLL COM would load into the host).
===========================================================================*/
#include "exwmiprv.h"
#include "exwmiclient.h"
#include "exwmiprv_listeners.h"
#include "excore.h"

__declspec(dllimport) HANDLE     WINAPI GlobalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) LPVOID     WINAPI GlobalLock(HANDLE memory);
__declspec(dllimport) BOOL       WINAPI GlobalUnlock(HANDLE memory);
__declspec(dllimport) HANDLE     WINAPI GlobalFree(HANDLE memory);
__declspec(dllimport) HRESULT    WINAPI CreateStreamOnHGlobal(HANDLE memory, BOOL freeAtRelease, PVOID *stream);
__declspec(dllimport) HRESULT    WINAPI CoUnmarshalInterface(PVOID stream, const EXWMI_GUID *interfaceId, PVOID *object);
__declspec(dllimport) HRESULT    WINAPI VariantClear(WMI_VALUE *value);
__declspec(dllimport) void       WINAPI VariantInit(WMI_VALUE *value);
__declspec(dllimport) WMI_ARRAY *WINAPI SafeArrayCreateVector(WORD kind, LONG lowestIndex, ULONG count);
__declspec(dllimport) HRESULT    WINAPI SafeArrayPutElement(WMI_ARRAY *array, LONG *index, PVOID element);

#define GMEM_MOVEABLE_                  0x0002u
#define NUMBER_CHARACTERS               24              /* 64 bits in decimal, with the sign and the NUL */
#define DEEPEST_NESTING                 16u             /* objects in objects */

static BOOL IsNested(LONG type)     { return type == CIM_OBJECT_; }
static BOOL IsWmiObject(LONG type)  { return type == CIM_WMI_OBJECT_; }

/*---------------------------------------------------------------------------
  Is it one?
---------------------------------------------------------------------------*/
/* `count` texts, one behind the other, are all there is in so many bytes. */
static BOOL AreTexts(const BYTE *place, DWORD bytes, DWORD count)
{
    LPCWSTR text = (LPCWSTR)place;
    DWORD left = bytes / sizeof(WCHAR);
    if (bytes % sizeof(WCHAR) != 0) return FALSE;
    for (; count != 0; count--) {
        while (left != 0 && *text != 0) { text++; left--; }
        if (left == 0) return FALSE;
        text++;
        left--;
    }
    return left == 0;
}

/* A block is read from its beginning to its end. */
typedef struct {
    const EVENT_DATA *Data;
    DWORD             End;                                      /* of the part that was read last */
} BLOCK_READER;

/* The next part, which has its place behind the last one and so many bytes, all of them in
   the block; NULL: that is not so. */
static const BYTE *NextPart(BLOCK_READER *reader, DWORD place, DWORD bytes)
{
    const EVENT_DATA *data = reader->Data;
    if (place < reader->End || (place & 7) != 0 || place >= data->Bytes || bytes > data->Bytes - place) return NULL;
    reader->End = place + bytes;
    return (const BYTE *)data + place;
}

/* The next part is one text, which ends somewhere in the block. */
static BOOL IsNextText(BLOCK_READER *reader, DWORD place)
{
    LPCWSTR text = (LPCWSTR)NextPart(reader, place, sizeof(WCHAR));
    DWORD characters;
    if (text == NULL) return FALSE;
    for (characters = (reader->Data->Bytes - place) / sizeof(WCHAR); characters != 0; characters--, reader->End += sizeof(WCHAR))
        if (*text++ == 0) return TRUE;
    return FALSE;
}

/* What CoMarshalInterface writes for an IWbemClassObject: OBJREF_CUSTOM with the class that
   makes the object of the bytes behind it, which has it all in it. */
static BOOL IsWholeWmiObject(const BYTE *bytes, DWORD count)
{
    static const DWORD beginning[] = { 0x574F454DUL, 4 };       /* "MEOW", OBJREF_CUSTOM */
    static const EXWMI_GUID interfaceId = { 0xDC12A681, 0x737F, 0x11CF, { 0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } };
    static const EXWMI_GUID classId =     { 0x4590F812, 0x1D3A, 0x11D0, { 0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } };
    const DWORD *words = (const DWORD *)bytes;
    return count > 48 && words[0] == beginning[0] && words[1] == beginning[1] &&
           ExWmiSameGuid((const EXWMI_GUID *)(bytes + 8), &interfaceId) && ExWmiSameGuid((const EXWMI_GUID *)(bytes + 24), &classId);
}

static BOOL IsBlock(const EVENT_DATA *data, DWORD room, DWORD nesting);

static BOOL IsValue(BLOCK_READER *reader, const DATA_PROPERTY *property, DWORD nesting)
{
    BOOL isArray = (property->Type & CIM_FLAG_ARRAY_) != 0;
    const BYTE *value;
    DWORD elementBytes;
    if (!ElementBytesOf(property->Type, &elementBytes)) return FALSE;
    if (property->Value == 0) return TRUE;                      /* none */
    value = NextPart(reader, property->Value, property->Bytes);
    if (value == NULL || (!isArray && property->Count != 1)) return FALSE;
    if (IsNested(property->Type)) return IsBlock((const EVENT_DATA *)value, property->Bytes, nesting + 1);
    if (IsWmiObject(property->Type)) return IsWholeWmiObject(value, property->Bytes);
    if (elementBytes == 0) return AreTexts(value, property->Bytes, property->Count);
    return property->Count <= property->Bytes && property->Count * elementBytes == property->Bytes;
}

static BOOL IsBlock(const EVENT_DATA *data, DWORD room, DWORD nesting)
{
    BLOCK_READER reader = { data, 0 };
    DWORD index;
    if (nesting > DEEPEST_NESTING || room < EVENT_DATA_BYTES(0) || data->Bytes > room || data->Bytes < EVENT_DATA_BYTES(0) ||
        data->PropertyCount > data->Bytes / sizeof(DATA_PROPERTY)) return FALSE;
    reader.End = EVENT_DATA_BYTES(data->PropertyCount);         /* the first part is behind the list of properties */
    if (!IsNextText(&reader, data->ClassName)) return FALSE;
    for (index = 0; index < data->PropertyCount; index++)
        if (!IsNextText(&reader, data->Property[index].Name) || !IsValue(&reader, &data->Property[index], nesting)) return FALSE;
    return TRUE;
}

BOOL IsEventData(const EVENT_DATA *data, DWORD room) { return IsBlock(data, room, 0); }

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
    if (bytes != 0) ExWmiCopyBytes(&number, element, bytes < sizeof(number) ? bytes : sizeof(number));
    switch (kind) {
    case VT_UI1_:  *(BYTE *)value = (BYTE)number; break;
    case VT_I2_:   *(short *)value = (type & ~CIM_FLAG_ARRAY_) == CIM_SINT8_ ? (short)(signed char)number : (short)number; break;
    case VT_I4_:   *(LONG *)value = (type & ~CIM_FLAG_ARRAY_) == CIM_UINT16_ ? (LONG)(WORD)number : (LONG)number; break;
    case VT_R4_:   *(DWORD *)value = number; break;
    case VT_R8_:   ExWmiCopyBytes(value, element, 8); break;
    case VT_BOOL_: *(short *)value = number != 0 ? -1 : 0; break;
    default:
        *(BSTR *)value = bytes != 0 ? TextOfNumber(type, element) : SysAllocString((LPCWSTR)element);
        if (*(BSTR *)value == NULL) return E_OUTOFMEMORY_;
    }
    return S_OK_;
}

static DWORD TextBytes(LPCWSTR text)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    return (length + 1) * sizeof(WCHAR);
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
    result = MakeEventObject(services, definition, nested, &instance);
    definition->Methods->Release(definition);
    if (EXWMI_FAILED(result)) return result;
    value->Kind = VT_UNKNOWN_;
    value->Object = instance;
    return S_OK_;
}

static HRESULT ConvertWmiObject(const BYTE *bytes, DWORD count, WMI_VALUE *value)
{
    static const EXWMI_GUID kIidClassObject = { 0xDC12A681, 0x737F, 0x11CF, { 0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } };
    HANDLE memory = GlobalAlloc(GMEM_MOVEABLE_, count);
    PVOID stream = NULL, place;
    HRESULT result;
    if (memory == NULL) return E_OUTOFMEMORY_;
    place = GlobalLock(memory);
    if (place != NULL) ExWmiCopyBytes(place, bytes, count);
    GlobalUnlock(memory);
    result = place != NULL ? CreateStreamOnHGlobal(memory, TRUE, &stream) : E_OUTOFMEMORY_;
    if (EXWMI_FAILED(result)) {
        GlobalFree(memory);
        return result;
    }
    result = CoUnmarshalInterface(stream, &kIidClassObject, &value->Object);
    if (EXWMI_SUCCEEDED(result)) value->Kind = VT_UNKNOWN_;
    ((COM_UNKNOWN *)stream)->Methods->Release((COM_UNKNOWN *)stream);
    return result;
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
    if (IsWmiObject(property->Type)) return ConvertWmiObject(bytes, property->Bytes, value);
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

HRESULT MakeEventObject(WBEM_SERVICES *services, WBEM_OBJECT *definition, const EVENT_DATA *data, WBEM_OBJECT **instance)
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
