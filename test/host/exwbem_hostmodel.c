/*===========================================================================
  exwbem_hostmodel.c -- Windows as the drivers of ExWbem.dll's queries need it on the build
  host (exwbem_query_hostdriver.c, exwbem_eventsystem_hostdriver.c): memory that is counted
  and may fail, BSTRs, the changes of a value's kind the queries of the tests can need, and
  WMI objects that have their properties from the test.
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "exwbem_hostmodel.h"

/*---------------------------------------------------------------------------
  Memory.
---------------------------------------------------------------------------*/
long g_blocks, g_failAt;

void *TakeBlock(size_t bytes)
{
    if (g_failAt != 0 && --g_failAt == 0) return NULL;
    g_blocks++;
    return calloc(1, bytes);
}
void GiveBlock(void *block) { if (block != NULL) { g_blocks--; free(block); } }

HANDLE GetProcessHeap(void) { return (HANDLE)1; }
PVOID  HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes)
{
    void *block = TakeBlock(bytes);
    (void)heap;
    if (block != NULL && (flags & 8) == 0) memset(block, 0xA5, bytes);
    return block;
}
BOOL   HeapFree(HANDLE heap, DWORD flags, PVOID memory) { (void)heap; (void)flags; GiveBlock(memory); return TRUE; }

INT lstrlenW(LPCWSTR text) { INT length = 0; while (text[length] != 0) length++; return length; }
BSTR SysAllocStringLen(LPCWSTR text, UINT length)
{
    DWORD bytes = length * 2;
    BYTE *block = (BYTE *)TakeBlock(4 + bytes + 2);
    if (block == NULL) return NULL;
    memcpy(block, &bytes, 4);
    if (text != NULL) memcpy(block + 4, text, bytes);
    return (BSTR)(block + 4);
}
BSTR SysAllocString(LPCWSTR text) { return SysAllocStringLen(text, (UINT)lstrlenW(text)); }
void SysFreeString(BSTR text) { if (text != NULL) GiveBlock((BYTE *)text - 4); }

LONG InterlockedIncrement(LONG volatile *value) { return ++*value; }
LONG InterlockedDecrement(LONG volatile *value) { return --*value; }

/* Western Europe's letters. */
INT LCMapStringW(DWORD locale, DWORD flags, LPCWSTR text, INT length, LPWSTR mapped, INT room)
{
    WCHAR letter = *text;
    if (locale != EXWMI_LOCALE_SYSTEM_DEFAULT || length != 1 || room < 1) return 0;
    if (flags == EXWMI_LCMAP_LOWERCASE && letter >= 0xC0 && letter <= 0xDE && letter != 0xD7) letter += 0x20;
    if (flags == 0x200 && letter >= 0xE0 && letter <= 0xFE && letter != 0xF7) letter -= 0x20;
    *mapped = letter;
    return 1;
}

/*---------------------------------------------------------------------------
  Values, and their change from one kind to another as oleaut32.dll does it with English
  numbers.
---------------------------------------------------------------------------*/
HRESULT VariantClear(WMI_VALUE *value)
{
    if (value->Kind == VT_BSTR_) SysFreeString(value->Text);
    if (value->Kind == VT_UNKNOWN_ && value->Object != NULL) ((COM_UNKNOWN *)value->Object)->Methods->Release((COM_UNKNOWN *)value->Object);
    value->Kind = VT_EMPTY_;
    return S_OK_;
}
HRESULT VariantCopy(WMI_VALUE *copy, const WMI_VALUE *value)
{
    WMI_VALUE made = *value;
    if (value->Kind == VT_BSTR_) {
        made.Text = SysAllocString(value->Text);
        if (made.Text == NULL) return E_OUTOFMEMORY_;
    }
    if (value->Kind == VT_UNKNOWN_) ((COM_UNKNOWN *)value->Object)->Methods->AddRef((COM_UNKNOWN *)value->Object);
    VariantClear(copy);
    *copy = made;
    return S_OK_;
}

static void ToCharacters(LPCWSTR text, char *characters, size_t room)
{
    size_t index;
    for (index = 0; index + 1 < room && text[index] != 0; index++) characters[index] = text[index] < 0x80 ? (char)text[index] : '?';
    characters[index] = 0;
}

static BOOL ToReal(const WMI_VALUE *value, double *real)
{
    char characters[100], *end;
    switch (value->Kind) {
    case VT_I2_:   *real = value->Truth; return TRUE;
    case VT_I4_:   *real = value->Number; return TRUE;
    case VT_UI1_:  *real = value->Bytes[0]; return TRUE;
    case VT_R4_:   *real = value->Single; return TRUE;
    case VT_R8_:   *real = value->Real; return TRUE;
    case VT_BOOL_: *real = value->Truth; return TRUE;
    case VT_BSTR_:
        ToCharacters(value->Text, characters, sizeof(characters));
        if (characters[strspn(characters, "+-0123456789.eE ")] != 0 || strpbrk(characters, "0123456789") == NULL) return FALSE;
        *real = strtod(characters, &end);
        while (*end == ' ') end++;
        return *end == 0;
    default:       return FALSE;
    }
}

HRESULT VariantChangeTypeEx(WMI_VALUE *changed, const WMI_VALUE *value, DWORD locale, WORD flags, WORD kind)
{
    static const HRESULT mismatch = (HRESULT)0x80020005L, overflow = (HRESULT)0x8002000AL;
    WMI_VALUE made = { kind };
    double real;
    char characters[100];
    if (locale != NUMBERS_IN_ENGLISH || flags != 0) abort();
    if (value->Kind == kind) return changed == value ? S_OK_ : VariantCopy(changed, value);
    if (kind == VT_BSTR_) {
        WCHAR text[100];
        int index;
        if (!ToReal(value, &real)) return mismatch;
        if (value->Kind == VT_R8_ || value->Kind == VT_R4_) snprintf(characters, sizeof(characters), value->Kind == VT_R4_ ? "%.7g" : "%.15g", real);
        else snprintf(characters, sizeof(characters), "%.0f", real);
        for (index = 0; index <= (int)strlen(characters); index++) text[index] = (BYTE)characters[index];
        made.Text = SysAllocString(text);
        if (made.Text == NULL) return E_OUTOFMEMORY_;
    } else if (kind == VT_BOOL_ && value->Kind == VT_BSTR_ && !ToReal(value, &real)) {
        ToCharacters(value->Text, characters, sizeof(characters));
        if (strcasecmp(characters, "true") != 0 && strcasecmp(characters, "false") != 0) return mismatch;
        made.Truth = strcasecmp(characters, "true") == 0 ? -1 : 0;
    } else {
        double most, least, whole;
        if (!ToReal(value, &real)) return mismatch;
        whole = __builtin_nearbyint(real);
        switch (kind) {
        case VT_R8_:   made.Real = real; break;
        case VT_R4_:   made.Single = (float)real; break;
        case VT_BOOL_: made.Truth = real != 0 ? -1 : 0; break;
        case VT_I2_: case VT_I4_: case VT_UI1_:
            most = kind == VT_I2_ ? 32767.0 : kind == VT_I4_ ? 2147483647.0 : 255.0;
            least = kind == VT_UI1_ ? 0.0 : -most - 1;
            if (whole < least || whole > most) return overflow;
            if (kind == VT_I2_) made.Truth = (SHORT)whole;
            else if (kind == VT_I4_) made.Number = (LONG)whole;
            else made.Bytes[0] = (BYTE)whole;
            break;
        default: return mismatch;
        }
    }
    VariantClear(changed);
    *changed = made;
    return S_OK_;
}

/*---------------------------------------------------------------------------
  Objects.
---------------------------------------------------------------------------*/
MODEL_OBJECT g_objects[OBJECTS_AT_MOST];

/* A copy is a block of its own. Its values are the original's, which nobody changes here. */
typedef struct { MODEL_OBJECT Object; const MODEL_OBJECT *Of; } MODEL_COPY;
static BOOL IsOriginal(const WBEM_OBJECT *object) { return (const MODEL_OBJECT *)object >= g_objects && (const MODEL_OBJECT *)object < g_objects + OBJECTS_AT_MOST; }

DWORD NumberOfObject(const WBEM_OBJECT *object, BOOL *isCopy)
{
    const MODEL_OBJECT *original = IsOriginal(object) ? (const MODEL_OBJECT *)object : ((const MODEL_COPY *)object)->Of;
    if (isCopy != NULL) *isCopy = !IsOriginal(object);
    return (DWORD)(original - g_objects);
}

static ULONG ObjectAddRef(WBEM_OBJECT *self) { return (ULONG)++((MODEL_OBJECT *)self)->References; }
static ULONG ObjectRelease(WBEM_OBJECT *self)
{
    LONG remaining;
    if (((MODEL_OBJECT *)self)->References == 0) abort();
    remaining = --((MODEL_OBJECT *)self)->References;
    if (remaining == 0 && !IsOriginal(self)) GiveBlock(self);
    return (ULONG)remaining;
}
static HRESULT ObjectClone(WBEM_OBJECT *self, WBEM_OBJECT **copy)
{
    MODEL_COPY *made = (MODEL_COPY *)TakeBlock(sizeof(*made));
    *copy = NULL;
    if (made == NULL) return WBEM_E_OUT_OF_MEMORY_;
    made->Object = *(const MODEL_OBJECT *)self;
    made->Object.References = 1;
    made->Of = &g_objects[NumberOfObject(self, NULL)];
    *copy = (WBEM_OBJECT *)&made->Object;
    return S_OK_;
}
static HRESULT ObjectQueryInterface(WBEM_OBJECT *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    static const EXWMI_GUID classObject = EXWMI_IID_WBEM_CLASS_OBJECT;
    if (!ExWmiSameGuid(interfaceId, &classObject)) abort();
    *object = self;
    ObjectAddRef(self);
    return S_OK_;
}
static HRESULT ObjectGet(WBEM_OBJECT *self, LPCWSTR name, LONG flags, WMI_VALUE *value, LONG *type, LONG *flavor)
{
    MODEL_OBJECT *object = (MODEL_OBJECT *)self;
    DWORD index;
    if (flags != 0 || flavor != NULL) abort();
    for (index = 0; index < object->PropertyCount; index++) {
        MODEL_PROPERTY *property = &object->Properties[index];
        if (!ExWmiSameName(property->Name, name)) continue;
        if (type != NULL) *type = property->Type;
        value->Kind = VT_EMPTY_;                /* WMI does not look at what was there */
        return VariantCopy(value, &property->Value);
    }
    return WBEM_E_NOT_FOUND_;
}
static HRESULT ObjectInheritsFrom(WBEM_OBJECT *self, LPCWSTR ancestor)
{
    WCHAR name[200];
    LPCWSTR at = ((MODEL_OBJECT *)self)->ClassNames;
    while (*at != 0) {
        DWORD length = 0;
        while (*at != '/') name[length++] = *at++;
        name[length] = 0;
        at++;
        if (ExWmiSameName(name, ancestor)) return S_OK_;
    }
    return S_FALSE_;
}
static const WBEM_OBJECT_METHODS kObjectMethods = {
    .QueryInterface = ObjectQueryInterface, .AddRef = ObjectAddRef, .Release = ObjectRelease, .Clone = ObjectClone, .Get = ObjectGet, .InheritsFrom = ObjectInheritsFrom
};

/*---------------------------------------------------------------------------
  The tests' lines.
---------------------------------------------------------------------------*/
static WCHAR g_text[1 << 20];
LPWSTR FromHex(const char *digits)
{
    size_t length = digits[0] == '-' ? 0 : strlen(digits) / 4, index;
    for (index = 0; index < length; index++) {
        char four[5] = { digits[4 * index], digits[4 * index + 1], digits[4 * index + 2], digits[4 * index + 3], 0 };
        g_text[index] = (WCHAR)strtoul(four, NULL, 16);
    }
    g_text[length] = 0;
    return g_text;
}
void PrintHex(LPCWSTR text)
{
    if (*text == 0) putchar('-');
    for (; *text != 0; text++) printf("%04x", *text);
}

void DefineObject(char *words)
{
    char *number = strtok(words, "\t"), *class = strtok(NULL, "\t"), *word;
    MODEL_OBJECT *object = &g_objects[atoi(number)];
    object->Methods = &kObjectMethods;
    object->References = 1;
    memcpy(object->ClassNames, FromHex(class), sizeof(object->ClassNames));
    while ((word = strtok(NULL, "\t")) != NULL) {
        MODEL_PROPERTY *property = &object->Properties[object->PropertyCount++];
        char *value = strchr(word, '='), *type = strchr(value, ':'), *data = strchr(type + 1, ':') + 1;
        size_t index;
        for (index = 0; word + index < value; index++) property->Name[index] = (BYTE)word[index];
        property->Type = atoi(type + 1);
        property->Value.Kind = (WORD)atoi(value + 1);
        switch (property->Value.Kind) {
        case VT_BSTR_:    property->Value.Text = SysAllocString(FromHex(data)); break;
        case VT_I4_:      property->Value.Number = (LONG)strtoll(data, NULL, 10); break;
        case VT_I2_:      property->Value.Truth = (SHORT)atoi(data); break;
        case VT_BOOL_:    property->Value.Truth = atoi(data) != 0 ? -1 : 0; break;
        case VT_UI1_:     property->Value.Bytes[0] = (BYTE)atoi(data); break;
        case VT_R4_:      property->Value.Single = (float)atof(data); break;
        case VT_R8_:      property->Value.Real = atof(data); break;
        case VT_UNKNOWN_: property->Value.Object = &g_objects[atoi(data)]; ObjectAddRef((WBEM_OBJECT *)property->Value.Object); break;
        default: break;
        }
    }
    puts("ok");
}

LPWSTR CopyText(LPCWSTR text)
{
    size_t bytes = ((size_t)lstrlenW(text) + 1) * 2;
    return (LPWSTR)memcpy(malloc(bytes), text, bytes);
}

