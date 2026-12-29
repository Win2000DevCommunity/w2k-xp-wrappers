/*===========================================================================
  exwmiprv_eventdata_hostdriver.c -- WMI events of programs without COM, from the
  program's call to WMI's object, on the build host: exwmiprv_eventdata_hosttest.py
  builds this 32-bit, with the address and undefined behaviour sanitizers, and runs it.

  Both ends are the project's own sources:
      modules/exncobjapi/exncobjapi.c         the functions a program calls
      modules/exncobjapi/exncobjapi_data.c    what it gives, as a block of bytes
      modules/exwmiprv/exwmiprv_eventdata.c   the block, looked at and made into an
                                              object of WMI's
  Between them, in place of the pipe, and around them stands this file: a source that
  keeps the block in memory of exactly its size, so that a step beyond it is seen; the
  functions of COM and of Windows that the sources call; and a model of WMI's classes and
  objects, whose Put copies what it gets.

  What is checked:
      * events made by chance -- every kind of value, lists of them, empty ones, objects
        in objects -- arrive as they were sent;
      * a block that is cut short, or in which something has been changed, is read
        nowhere outside its memory and does not take long, whether it still counts as an
        event or not;
      * the blocks a hostile program would make are refused: parts that share their
        bytes, an object that contains itself, too many objects in objects, a reference
        in place of an object, counts that do not fit;
      * with each request for memory failing in turn, everything is given back;
      * names are the same or not whatever the user's language (include/exwminame.h).

  Output: "FAIL ..." for a check that fails, "RESULT checks failures" at the end.
  Usage: exwmiprv_eventdata_hostdriver ROUNDS SEED
===========================================================================*/
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "exncobjapi.h"
#include "exwmiprv_listeners.h"
#include "exwmiclient.h"

static unsigned long g_checks, g_failures;
static void Check(int isGood, const char *what, unsigned long value)
{
    g_checks++;
    if (isGood) return;
    if (++g_failures <= 40) printf("FAIL %s (%lu)\n", what, value);
}

/*---------------------------------------------------------------------------
  Memory: every block has to be given back, and a request may fail.
---------------------------------------------------------------------------*/
static long g_blocks;
static long g_failAt;                           /* the request that fails, counted down; 0: none */

static void *TakeBlock(size_t bytes)
{
    void *block;
    if (g_failAt != 0 && --g_failAt == 0) return NULL;
    block = calloc(1, bytes);
    g_blocks++;
    return block;
}
static void GiveBlock(void *block)
{
    if (block == NULL) return;
    g_blocks--;
    free(block);
}

HANDLE GetProcessHeap(void) { return (HANDLE)1; }
PVOID  HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes) { (void)heap; (void)flags; return TakeBlock(bytes); }
BOOL   HeapFree(HANDLE heap, DWORD flags, PVOID memory) { (void)heap; (void)flags; GiveBlock(memory); return TRUE; }

/*---------------------------------------------------------------------------
  Windows and COM, as far as the sources need them.
---------------------------------------------------------------------------*/
void  InitializeCriticalSection(PVOID section) { (void)section; }
void  DeleteCriticalSection(PVOID section)     { (void)section; }
void  EnterCriticalSection(PVOID section)      { (void)section; }
void  LeaveCriticalSection(PVOID section)      { (void)section; }
BOOL  DisableThreadLibraryCalls(HMODULE module) { (void)module; return TRUE; }
ULONG ExCoreGuardedCall(EXCORE_GUARDED_ROUTINE routine, void *argument) { routine(argument); return 0; }

/* Small letters of Western Europe: all exwminame.h asks for here, one character at a time. */
INT LCMapStringW(DWORD locale, DWORD flags, LPCWSTR text, INT length, LPWSTR mapped, INT room)
{
    if (locale != EXWMI_LOCALE_SYSTEM_DEFAULT || flags != EXWMI_LCMAP_LOWERCASE || length != 1 || room < 1) return 0;
    *mapped = *text >= 0xC0 && *text <= 0xDE && *text != 0xD7 ? (WCHAR)(*text + 0x20) : *text;
    return 1;
}

static DWORD Length(LPCWSTR text)
{
    DWORD length = 0;
    while (text[length] != 0) length++;
    return length;
}
static int IsSameText(LPCWSTR first, LPCWSTR second)
{
    return first != NULL && second != NULL && Length(first) == Length(second) && memcmp(first, second, Length(first) * 2) == 0;
}

BSTR SysAllocString(LPCWSTR text)
{
    DWORD bytes = Length(text) * 2;
    BYTE *block = (BYTE *)TakeBlock(4 + bytes + 2);
    if (block == NULL) return NULL;
    memcpy(block, &bytes, 4);
    memcpy(block + 4, text, bytes);
    return (BSTR)(block + 4);
}
void SysFreeString(BSTR text) { if (text != NULL) GiveBlock((BYTE *)text - 4); }

static DWORD KindBytes(WORD kind)
{
    switch (kind) {
    case VT_UI1_: return 1;
    case VT_I2_: case VT_BOOL_: return 2;
    case VT_R8_: return 8;
    default: return 4;
    }
}

typedef struct { WMI_ARRAY Array; WORD Kind; } MODEL_ARRAY;
WMI_ARRAY *SafeArrayCreateVector(WORD kind, LONG lowestIndex, ULONG count)
{
    MODEL_ARRAY *array = (MODEL_ARRAY *)TakeBlock(sizeof(*array));
    if (array == NULL) return NULL;
    array->Kind = kind;
    array->Array.Dimensions = 1;
    array->Array.ElementBytes = KindBytes(kind);
    array->Array.Count = count;
    array->Array.LowestIndex = lowestIndex;
    array->Array.Data = TakeBlock(count * KindBytes(kind) + 1);
    if (array->Array.Data != NULL) return &array->Array;
    GiveBlock(array);
    return NULL;
}
HRESULT SafeArrayPutElement(WMI_ARRAY *array, LONG *index, PVOID element)
{
    BYTE *place = (BYTE *)array->Data + *index * array->ElementBytes;
    if (*index < 0 || (ULONG)*index >= array->Count) abort();
    if (((MODEL_ARRAY *)array)->Kind == VT_BSTR_) {             /* the array has a copy of its own */
        BSTR copy = SysAllocString((LPCWSTR)element);
        if (copy == NULL) return E_OUTOFMEMORY_;
        memcpy(place, &copy, sizeof(copy));
    } else {
        memcpy(place, element, array->ElementBytes);
    }
    return S_OK_;
}
static void DestroyArray(WMI_ARRAY *array)
{
    ULONG index;
    for (index = 0; ((MODEL_ARRAY *)array)->Kind == VT_BSTR_ && index < array->Count; index++) SysFreeString(((BSTR *)array->Data)[index]);
    GiveBlock(array->Data);
    GiveBlock(array);
}

void    VariantInit(WMI_VALUE *value) { value->Kind = VT_EMPTY_; }                  /* as Windows': nothing else is touched */
HRESULT VariantClear(WMI_VALUE *value)
{
    if ((value->Kind & VT_ARRAY_) != 0) DestroyArray(value->Array);
    else if (value->Kind == VT_BSTR_) SysFreeString(value->Text);
    else if (value->Kind == VT_UNKNOWN_) ((COM_UNKNOWN *)value->Object)->Methods->Release((COM_UNKNOWN *)value->Object);
    value->Kind = VT_EMPTY_;
    return S_OK_;
}

/* Memory with a handle, and streams on it. */
HANDLE  GlobalAlloc(UINT flags, SIZE_T bytes) { (void)flags; return TakeBlock(bytes); }
LPVOID  GlobalLock(HANDLE memory)   { return memory; }
BOOL    GlobalUnlock(HANDLE memory) { (void)memory; return TRUE; }
HANDLE  GlobalFree(HANDLE memory)   { GiveBlock(memory); return NULL; }

typedef struct {
    const PVOID *Methods;                       /* IStream's, by their places in its table */
    HANDLE       Memory;
    LONGLONG     Place;
} MODEL_STREAM;
static HRESULT StreamQueryInterface(MODEL_STREAM *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    (void)self; (void)interfaceId; (void)object;
    return E_NOINTERFACE_;
}
static ULONG StreamAddRef(MODEL_STREAM *self) { (void)self; return 2; }
static ULONG StreamRelease(MODEL_STREAM *self)
{
    GiveBlock(self->Memory);
    GiveBlock(self);
    return 0;
}
static HRESULT StreamSeek(MODEL_STREAM *self, LONGLONG distance, DWORD origin, LONGLONG *place)
{
    if (distance != 0 || origin != 1) abort();
    *place = self->Place;
    return S_OK_;
}
static const PVOID kStreamMethods[6] = {
    (PVOID)StreamQueryInterface, (PVOID)StreamAddRef, (PVOID)StreamRelease, NULL, NULL, (PVOID)StreamSeek
};
HRESULT CreateStreamOnHGlobal(HANDLE memory, BOOL freeAtRelease, PVOID *stream)
{
    MODEL_STREAM *made = (MODEL_STREAM *)TakeBlock(sizeof(*made));
    if (made == NULL) return E_OUTOFMEMORY_;
    if (!freeAtRelease) abort();
    made->Methods = kStreamMethods;
    made->Memory = memory;
    *stream = made;
    return S_OK_;
}
static HRESULT GetHGlobalFromStream(MODEL_STREAM *stream, HANDLE *memory) { *memory = stream->Memory; return S_OK_; }

/*---------------------------------------------------------------------------
  WMI's objects: an instance keeps a copy of every value it is given.
---------------------------------------------------------------------------*/
typedef struct _MODEL_PROPERTY {
    struct _MODEL_PROPERTY *Next;
    WMI_VALUE               Value;              /* its own */
    WCHAR                   Name[64];
} MODEL_PROPERTY;
typedef struct {
    const WBEM_OBJECT_METHODS *Methods;
    LONG                       References;
    WCHAR                      ClassName[64];
    MODEL_PROPERTY            *Properties;
} MODEL_OBJECT;

static ULONG ObjectAddRef(WBEM_OBJECT *self) { return (ULONG)++((MODEL_OBJECT *)self)->References; }
static ULONG ObjectRelease(WBEM_OBJECT *self)
{
    MODEL_OBJECT *object = (MODEL_OBJECT *)self;
    if (--object->References != 0) return (ULONG)object->References;
    while (object->Properties != NULL) {
        MODEL_PROPERTY *property = object->Properties;
        object->Properties = property->Next;
        VariantClear(&property->Value);
        GiveBlock(property);
    }
    GiveBlock(object);
    return 0;
}

static HRESULT CopyValue(const WMI_VALUE *from, WMI_VALUE *to)
{
    *to = *from;
    if ((from->Kind & VT_ARRAY_) != 0) {
        WORD kind = from->Kind & (WORD)~VT_ARRAY_;
        LONG index;
        to->Array = SafeArrayCreateVector(kind, 0, from->Array->Count);
        for (index = 0; to->Array != NULL && index < (LONG)from->Array->Count; index++) {
            BYTE *element = (BYTE *)from->Array->Data + index * KindBytes(kind);
            if (EXWMI_FAILED(SafeArrayPutElement(to->Array, &index, kind == VT_BSTR_ ? (PVOID)*(BSTR *)element : element))) {
                DestroyArray(to->Array);
                to->Array = NULL;
            }
        }
        if (to->Array == NULL) to->Kind = VT_EMPTY_;
    } else if (from->Kind == VT_BSTR_) {
        to->Text = SysAllocString(from->Text);
        if (to->Text == NULL) to->Kind = VT_EMPTY_;
    } else if (from->Kind == VT_UNKNOWN_) {
        ObjectAddRef((WBEM_OBJECT *)from->Object);
    }
    return to->Kind == from->Kind ? S_OK_ : E_OUTOFMEMORY_;
}

static HRESULT ObjectPut(WBEM_OBJECT *self, LPCWSTR name, LONG flags, WMI_VALUE *value, LONG type)
{
    MODEL_OBJECT *object = (MODEL_OBJECT *)self;
    MODEL_PROPERTY *property;
    if (flags != 0 || type != 0) abort();
    if (Length(name) >= 64) return WBEM_E_NOT_FOUND_;           /* no class here has such a property */
    property = (MODEL_PROPERTY *)TakeBlock(sizeof(*property));
    if (property == NULL) return E_OUTOFMEMORY_;
    memcpy(property->Name, name, Length(name) * 2);
    if (EXWMI_FAILED(CopyValue(value, &property->Value))) {
        GiveBlock(property);
        return E_OUTOFMEMORY_;
    }
    property->Next = object->Properties;
    object->Properties = property;
    return S_OK_;
}

static long g_objectsMade;
static WBEM_OBJECT *MakeObject(LPCWSTR className);
static HRESULT ObjectSpawnInstance(WBEM_OBJECT *self, LONG flags, WBEM_OBJECT **instance)
{
    if (flags != 0) abort();
    *instance = MakeObject(((MODEL_OBJECT *)self)->ClassName);
    return *instance != NULL ? S_OK_ : E_OUTOFMEMORY_;
}
static const WBEM_OBJECT_METHODS kObjectMethods = {
    .AddRef = ObjectAddRef, .Release = ObjectRelease, .Put = ObjectPut, .SpawnInstance = ObjectSpawnInstance
};
static WBEM_OBJECT *MakeObject(LPCWSTR className)
{
    MODEL_OBJECT *object = (MODEL_OBJECT *)TakeBlock(sizeof(*object));
    if (object == NULL) return NULL;
    g_objectsMade++;
    object->Methods = &kObjectMethods;
    object->References = 1;
    memcpy(object->ClassName, className, Length(className) * 2);
    return (WBEM_OBJECT *)object;
}

/* The namespace: it has every class whose name begins with "K". */
static HRESULT NamespaceGetObject(WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID *object, PVOID *callResult)
{
    (void)self;
    if (flags != 0 || context != NULL || callResult != NULL) abort();
    *object = NULL;
    if (path[0] != 'K' || Length(path) >= 64) return WBEM_E_NOT_FOUND_;
    *object = MakeObject(path);
    return *object != NULL ? S_OK_ : E_OUTOFMEMORY_;
}
static const WBEM_SERVICES_METHODS kNamespaceMethods = { .GetObject = NamespaceGetObject };
static WBEM_SERVICES g_namespace = { &kNamespaceMethods };

/* One of WMI's own objects, as COM carries it: the reference's head and the number the test
   has given the object. */
#define WMI_OBJECT_HEAD_BYTES   48
static const BYTE kWmiObjectHead[WMI_OBJECT_HEAD_BYTES] = {
    'M', 'E', 'O', 'W', 4, 0, 0, 0,
    0x81, 0xA6, 0x12, 0xDC, 0x7F, 0x73, 0xCF, 0x11, 0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24,
    0x12, 0xF8, 0x90, 0x45, 0x3A, 0x1D, 0xD0, 0x11, 0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24,
    0, 0, 0, 0, 4, 0, 0, 0
};
static HRESULT CoMarshalInterface(MODEL_STREAM *stream, const EXWMI_GUID *interfaceId, PVOID object, DWORD context, PVOID reserved, DWORD flags)
{
    (void)interfaceId; (void)reserved;
    if (context != 0 || flags != 0) abort();
    stream->Memory = TakeBlock(WMI_OBJECT_HEAD_BYTES + 100);    /* the memory is longer than what stands in it */
    if (stream->Memory == NULL) return E_OUTOFMEMORY_;
    memcpy(stream->Memory, kWmiObjectHead, WMI_OBJECT_HEAD_BYTES);
    memcpy((BYTE *)stream->Memory + WMI_OBJECT_HEAD_BYTES, &object, 4);
    stream->Place = WMI_OBJECT_HEAD_BYTES + 4;
    return S_OK_;
}
static HRESULT CreateStreamInMemory(HANDLE memory, BOOL freeAtRelease, PVOID *stream)
{
    if (memory != NULL) abort();
    return CreateStreamOnHGlobal(NULL, freeAtRelease, stream);
}
HRESULT CoUnmarshalInterface(PVOID stream, const EXWMI_GUID *interfaceId, PVOID *object)
{
    static const EXWMI_GUID classObject = { 0xDC12A681, 0x737F, 0x11CF, { 0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } };
    WCHAR name[8] = L"Carried";
    if (!ExWmiSameGuid(interfaceId, &classObject)) abort();
    if (memcmp(((MODEL_STREAM *)stream)->Memory, kWmiObjectHead, WMI_OBJECT_HEAD_BYTES - 8) != 0) abort();
    *object = MakeObject(name);
    if (*object == NULL) return E_OUTOFMEMORY_;
    ((MODEL_OBJECT *)*object)->ClassName[40] = ((WCHAR *)((MODEL_STREAM *)stream)->Memory)[WMI_OBJECT_HEAD_BYTES / 2];
    return S_OK_;
}

static int g_hasCom = 1;
HMODULE GetModuleHandleW(LPCWSTR module)
{
    static const WCHAR com[] = L"ole32.dll";
    if (!IsSameText(module, com)) abort();
    return g_hasCom ? (HMODULE)&g_hasCom : NULL;
}
FARPROC GetProcAddress(HMODULE module, LPCSTR name)
{
    (void)module;
    if (strcmp(name, "CreateStreamOnHGlobal") == 0) return (FARPROC)CreateStreamInMemory;
    if (strcmp(name, "CoMarshalInterface") == 0) return (FARPROC)CoMarshalInterface;
    if (strcmp(name, "GetHGlobalFromStream") == 0) return (FARPROC)GetHGlobalFromStream;
    abort();
}

/*---------------------------------------------------------------------------
  In place of the pipe: the source keeps what it is given.
---------------------------------------------------------------------------*/
struct _EVENT_CLASS { WCHAR Name[64]; };
struct _SOURCE { int Unused; };
static struct _SOURCE g_theSource;
static WAITING_EVENT *g_sent;                   /* the last one; the test's to free */
static int g_isWanted = 1;

SOURCE *OpenSource(LPCWSTR namespaceName, LPCWSTR provider, BOOL isBatched, DWORD bufferBytes, DWORD latency, PVOID user,
                   EVENT_SOURCE_CALLBACK callback)
{
    (void)namespaceName; (void)provider; (void)isBatched; (void)bufferBytes; (void)latency; (void)user; (void)callback;
    return &g_theSource;
}
void CloseSource(SOURCE *source) { (void)source; }
void HoldSource(SOURCE *source)  { (void)source; }
void LetSourceGo(SOURCE *source) { (void)source; }
EVENT_CLASS *ClassOfSource(SOURCE *source, LPCWSTR className)
{
    static EVENT_CLASS theClass;
    (void)source; (void)className;
    return &theClass;
}
BOOL IsClassWanted(SOURCE *source, const EVENT_CLASS *eventClass) { (void)source; (void)eventClass; return g_isWanted; }
WAITING_EVENT *MakeWaitingEvent(const EVENT_CLASS *eventClass, DWORD dataBytes)
{
    DWORD before = __builtin_offsetof(WAITING_EVENT, Message) + PIPE_EVENT_BYTES;
    WAITING_EVENT *event = (WAITING_EVENT *)TakeBlock(before + dataBytes);
    (void)eventClass;
    if (event != NULL) event->Message.Head.Bytes = PIPE_EVENT_BYTES + dataBytes;
    return event;
}
BOOL SendWaitingEvent(SOURCE *source, WAITING_EVENT *event)
{
    (void)source;
    GiveBlock(g_sent);
    g_sent = event;
    return TRUE;
}

/* What the module exports. */
HANDLE WmiEventSourceConnect(LPCWSTR namespaceName, LPCWSTR provider, BOOL isBatched, DWORD bufferBytes, DWORD latency, PVOID user,
                             EVENT_SOURCE_CALLBACK callback);
HANDLE WmiCreateObjectWithFormat(HANDLE source, LPCWSTR className, DWORD flags, LPCWSTR format);
HANDLE WmiCreateObject(HANDLE source, LPCWSTR className, DWORD flags);
BOOL   WmiAddObjectProp(HANDLE object, LPCWSTR name, LONG type, DWORD *index);
BOOL   WmiSetAndCommitObject(HANDLE object, DWORD flags, ...);
BOOL   WmiCommitObject(HANDLE object);
BOOL   WmiDestroyObject(HANDLE object);
#define SEND_WITH_LIST          2u              /* WMI_USE_VA_LIST */

/*---------------------------------------------------------------------------
  Chance.
---------------------------------------------------------------------------*/
static unsigned g_random;
static unsigned Chance(unsigned below)
{
    g_random = g_random * 1103515245u + 12345u;
    return ((g_random >> 8) & 0x7FFFFF) % below;
}
static DWORD AnyNumber(void)
{
    static const DWORD corners[] = { 0, 1, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000u, 0xFFFFFFFFu };
    return Chance(3) == 0 ? corners[Chance(sizeof(corners) / sizeof(corners[0]))] : Chance(0x7FFFFF) * 521u + Chance(521);
}
static void AnyText(WCHAR *text, unsigned longest)
{
    unsigned length = Chance(longest + 1), index;
    for (index = 0; index < length; index++) text[index] = (WCHAR)(1 + Chance(0xFFFE));
    text[length] = 0;
}

/*---------------------------------------------------------------------------
  An event of chance, and what WMI has to get.
---------------------------------------------------------------------------*/
#define PROPERTIES_AT_MOST      9
#define ELEMENTS_AT_MOST        5
#define LONGEST_TEXT            12
typedef struct _SENT_EVENT SENT_EVENT;
typedef struct {
    WCHAR       Name[8];
    LONG        Type;
    int         HasValue;
    DWORD       Count;                          /* of a list */
    DWORD       Low[ELEMENTS_AT_MOST], High[ELEMENTS_AT_MOST];                  /* numbers of up to 8 bytes */
    BYTE        Elements[ELEMENTS_AT_MOST * 8];                                 /* ... as the program has them in a list */
    WCHAR       Text[ELEMENTS_AT_MOST][LONGEST_TEXT + 1];
    LPCWSTR     Texts[ELEMENTS_AT_MOST];
    SENT_EVENT *Nested;
} SENT_VALUE;
struct _SENT_EVENT {
    WCHAR      ClassName[8];
    DWORD      Count;
    SENT_VALUE Value[PROPERTIES_AT_MOST];
    HANDLE     Object;                          /* the library's */
};

static const LONG kNumberTypes[] = {
    CIM_SINT8_, CIM_UINT8_, CIM_SINT16_, CIM_UINT16_, CIM_CHAR16_, CIM_BOOLEAN_, CIM_SINT32_, CIM_UINT32_, CIM_REAL32_,
    CIM_REAL64_, CIM_SINT64_, CIM_UINT64_
};
static const LONG kTextTypes[] = { CIM_STRING_, CIM_DATETIME_, CIM_REFERENCE_ };

static float  FloatOf(DWORD number)  { return (float)(LONG)number / 16; }
static double DoubleOf(DWORD number) { return (double)(LONG)number / 1024; }

/* One element, as it stands in the program's memory. */
static void WriteElement(LONG type, DWORD low, DWORD high, BYTE *place)
{
    DWORD both[2] = { low, high }, bytes;
    float narrow = FloatOf(low);
    double wide = DoubleOf(low);
    ElementBytesOf(type, &bytes);
    if (type == CIM_REAL32_) memcpy(place, &narrow, 4);
    else if (type == CIM_REAL64_) memcpy(place, &wide, 8);
    else memcpy(place, both, bytes);
}

static SENT_EVENT *MakeEvent(HANDLE source, unsigned nesting)
{
    SENT_EVENT *event = (SENT_EVENT *)calloc(1, sizeof(*event));
    DWORD index, element, bytes;
    event->ClassName[0] = 'K';
    event->ClassName[1] = (WCHAR)('A' + Chance(26));
    event->Count = Chance(PROPERTIES_AT_MOST + 1);
    event->Object = WmiCreateObject(source, event->ClassName, 0);
    for (index = 0; index < event->Count; index++) {
        SENT_VALUE *value = &event->Value[index];
        unsigned kind = Chance(10);
        value->Name[0] = 'P';
        value->Name[1] = (WCHAR)('0' + index);
        value->Name[2] = Chance(2) == 0 ? 0xE9 : 0;             /* a letter beyond ASCII */
        value->Type = kind < 6 ? kNumberTypes[Chance(12)] : kind < 8 ? kTextTypes[Chance(3)] : kind == 8 ? CIM_OBJECT_ : CIM_WMI_OBJECT_;
        if (kind == 8 && nesting >= 3) value->Type = CIM_STRING_;
        if (kind < 8 && Chance(3) == 0) value->Type |= CIM_FLAG_ARRAY_;
        value->HasValue = Chance(6) != 0;
        value->Count = Chance(ELEMENTS_AT_MOST + 1);
        ElementBytesOf(value->Type, &bytes);
        for (element = 0; element < ELEMENTS_AT_MOST; element++) {
            value->Low[element] = AnyNumber();
            value->High[element] = AnyNumber();
            AnyText(value->Text[element], LONGEST_TEXT);
            value->Texts[element] = value->Text[element];
            if (bytes != 0) WriteElement(value->Type & ~CIM_FLAG_ARRAY_, value->Low[element], value->High[element], value->Elements + element * bytes);
        }
        /* nothing else has no value: a number that is no list is always there */
        if (bytes != 0 && (value->Type & CIM_FLAG_ARRAY_) == 0) value->HasValue = 1;
        if (value->Type == CIM_OBJECT_ && value->HasValue) value->Nested = MakeEvent(source, nesting + 1);
        WmiAddObjectProp(event->Object, value->Name, value->Type, NULL);
    }
    return event;
}

static void ForgetEvent(SENT_EVENT *event)
{
    DWORD index;
    for (index = 0; index < event->Count; index++) if (event->Value[index].Nested != NULL) ForgetEvent(event->Value[index].Nested);
    if (event->Object != NULL) WmiDestroyObject(event->Object);
    free(event);
}

/* The arguments a C program would pass for the event, and with them the call. Its objects
   get their values first. */
static BOOL Send(SENT_EVENT *event)
{
    DWORD arguments[PROPERTIES_AT_MOST * 2 + 1] = { 0 }, count = 0, index;
    DWORD *list = arguments;
    for (index = 0; index < event->Count; index++) {
        SENT_VALUE *value = &event->Value[index];
        LONG element = value->Type & ~CIM_FLAG_ARRAY_;
        DWORD bytes;
        double wide;
        ElementBytesOf(value->Type, &bytes);
        if ((value->Type & CIM_FLAG_ARRAY_) != 0) {
            arguments[count++] = !value->HasValue ? 0 : bytes != 0 ? (DWORD)value->Elements : (DWORD)value->Texts;
            arguments[count++] = value->Count;
        } else if (element == CIM_REAL32_ || element == CIM_REAL64_) {
            wide = element == CIM_REAL32_ ? (double)FloatOf(value->Low[0]) : DoubleOf(value->Low[0]);
            memcpy(&arguments[count], &wide, 8);
            count += 2;
        } else if (element == CIM_SINT64_ || element == CIM_UINT64_) {
            arguments[count++] = value->Low[0];
            arguments[count++] = value->High[0];
        } else if (bytes != 0) {
            arguments[count++] = value->Low[0];
        } else if (element == CIM_OBJECT_) {
            if (value->Nested != NULL && !Send(value->Nested)) return FALSE;
            arguments[count++] = value->Nested != NULL ? (DWORD)value->Nested->Object : 0;
        } else if (element == CIM_WMI_OBJECT_) {
            arguments[count++] = value->HasValue ? value->Low[0] | 1 : 0;
        } else {
            arguments[count++] = value->HasValue ? (DWORD)value->Text[0] : 0;
        }
    }
    return WmiSetAndCommitObject(event->Object, SEND_WITH_LIST, &list);
}

static int IsElement(const SENT_VALUE *value, DWORD index, WORD kind, const BYTE *place)
{
    LONG type = value->Type & ~CIM_FLAG_ARRAY_;
    DWORD low = value->Low[index], number = 0;
    unsigned long long both = (unsigned long long)value->High[index] << 32 | low;
    BYTE expected[8] = { 0 };
    char digits[32];
    WCHAR text[32];
    int character;
    if (kind != VT_BSTR_ && kind != VT_R8_) memcpy(&number, place, KindBytes(kind));
    switch (type) {
    case CIM_UINT8_:   return kind == VT_UI1_ && number == (low & 0xFF);
    case CIM_SINT8_:   return kind == VT_I2_ && (short)number == (signed char)low;
    case CIM_SINT16_: case CIM_CHAR16_: return kind == VT_I2_ && (short)number == (short)low;
    case CIM_UINT16_:  return kind == VT_I4_ && number == (low & 0xFFFF);
    case CIM_SINT32_: case CIM_UINT32_: return kind == VT_I4_ && number == low;
    case CIM_BOOLEAN_: return kind == VT_BOOL_ && (short)number == ((low & 0xFFFF) != 0 ? -1 : 0);
    case CIM_REAL32_: case CIM_REAL64_:
        WriteElement(type, low, 0, expected);
        return kind == (type == CIM_REAL32_ ? VT_R4_ : VT_R8_) && memcmp(expected, place, KindBytes(kind)) == 0;
    case CIM_SINT64_: case CIM_UINT64_:
        if (type == CIM_SINT64_) sprintf(digits, "%lld", (long long)both);
        else sprintf(digits, "%llu", both);
        for (character = 0; digits[character] != 0; character++) text[character] = (WCHAR)digits[character];
        text[character] = 0;
        return kind == VT_BSTR_ && IsSameText(*(const BSTR *)place, text);
    default:
        return kind == VT_BSTR_ && IsSameText(*(const BSTR *)place, value->Text[index]);
    }
}

static const MODEL_PROPERTY *PropertyOf(const MODEL_OBJECT *object, LPCWSTR name)
{
    const MODEL_PROPERTY *property;
    for (property = object->Properties; property != NULL && !IsSameText(property->Name, name); property = property->Next) { }
    return property;
}

static int IsEvent(const SENT_EVENT *event, const MODEL_OBJECT *object)
{
    DWORD index, element, count = 0;
    const MODEL_PROPERTY *property;
    if (!IsSameText(event->ClassName, object->ClassName)) return 0;
    for (property = object->Properties; property != NULL; property = property->Next) count++;
    if (count != event->Count) return 0;
    for (index = 0; index < event->Count; index++) {
        const SENT_VALUE *value = &event->Value[index];
        const WMI_VALUE *arrived;
        property = PropertyOf(object, value->Name);
        if (property == NULL) return 0;
        arrived = &property->Value;
        if (!value->HasValue) {
            if (arrived->Kind != VT_NULL_) return 0;
        } else if ((value->Type & CIM_FLAG_ARRAY_) != 0) {
            WORD kind = arrived->Kind & (WORD)~VT_ARRAY_;
            if ((arrived->Kind & VT_ARRAY_) == 0 || arrived->Array->Count != value->Count) return 0;
            for (element = 0; element < value->Count; element++)
                if (!IsElement(value, element, kind, (const BYTE *)arrived->Array->Data + element * KindBytes(kind))) return 0;
        } else if (value->Type == CIM_OBJECT_) {
            if (arrived->Kind != VT_UNKNOWN_ || !IsEvent(value->Nested, (const MODEL_OBJECT *)arrived->Object)) return 0;
        } else if (value->Type == CIM_WMI_OBJECT_) {
            if (arrived->Kind != VT_UNKNOWN_ || ((const MODEL_OBJECT *)arrived->Object)->ClassName[40] != (WCHAR)(value->Low[0] | 1)) return 0;
        } else if (!IsElement(value, 0, arrived->Kind, arrived->Bytes)) {
            return 0;
        }
    }
    return 1;
}

/*---------------------------------------------------------------------------
  The host's end.
---------------------------------------------------------------------------*/
/* A copy of the block in memory of exactly so many bytes. */
static EVENT_DATA *CopyOfBlock(const EVENT_DATA *data, DWORD bytes)
{
    EVENT_DATA *copy = (EVENT_DATA *)malloc(bytes != 0 ? bytes : 1);
    memcpy(copy, data, bytes);
    return copy;
}

/* The object the block becomes; NULL: it is no event, or there is no memory. */
static MODEL_OBJECT *Arrive(const EVENT_DATA *data, DWORD room)
{
    WBEM_OBJECT *definition = NULL, *instance = NULL;
    if (!IsEventData(data, room)) return NULL;
    if (EXWMI_FAILED(TakeDefinition(&g_namespace, ClassOfData(data), &definition))) return NULL;
    if (EXWMI_FAILED(MakeEventObject(&g_namespace, definition, data, &instance))) instance = NULL;
    definition->Methods->Release(definition);
    return (MODEL_OBJECT *)instance;
}
static void LetGo(MODEL_OBJECT *object) { if (object != NULL) ObjectRelease((WBEM_OBJECT *)object); }

static DWORD SentBytes(void) { return g_sent->Message.Head.Bytes - PIPE_EVENT_BYTES; }

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
/* What arrives is what was sent; and with one thing changed in it nothing bad happens. */
static void CheckEventsOfChance(HANDLE source, unsigned rounds)
{
    unsigned round, change;
    for (round = 0; round < rounds; round++) {
        SENT_EVENT *event = MakeEvent(source, 0);
        EVENT_DATA *block;
        MODEL_OBJECT *object;
        DWORD bytes, shorter;
        if (!Send(event)) {
            Check(0, "an event is not sent", round);
            ForgetEvent(event);
            continue;
        }
        bytes = SentBytes();
        block = CopyOfBlock(&g_sent->Message.Data, bytes);
        Check((bytes & 7) == 0, "an event's block is a multiple of 8 bytes long", bytes);
        object = Arrive(block, bytes);
        Check(object != NULL && IsEvent(event, object), "an event arrives as it was sent", round);
        LetGo(object);
        for (shorter = 0; shorter < bytes; shorter += 1 + Chance(16)) {
            EVENT_DATA *cut = CopyOfBlock(block, shorter);
            Check(!IsEventData(cut, shorter), "a block that is cut short is no event", shorter);
            if (shorter >= sizeof(DWORD)) {                     /* ... also when it says that it is so short */
                cut->Bytes = shorter;
                LetGo(Arrive(cut, shorter));
            }
            free(cut);
        }
        for (change = 0; change < 60; change++) {
            EVENT_DATA *changed = CopyOfBlock(block, bytes);
            unsigned times = 1 + Chance(3);
            while (times-- != 0) {
                DWORD at = Chance(3) != 0 && bytes >= 64 ? Chance(64) : Chance(bytes);
                if (Chance(2) == 0) ((BYTE *)changed)[at] = (BYTE)Chance(256);
                else ((DWORD *)changed)[at / 4] = Chance(2) == 0 ? Chance(bytes * 2) & ~7u : AnyNumber();
            }
            LetGo(Arrive(changed, bytes));
            free(changed);
        }
        g_checks += 60;                                         /* the sanitizers are the judges of these */
        free(block);
        ForgetEvent(event);
    }
}

/* Every request for memory fails once: nothing is left, and the same event still goes. */
static void CheckWithoutMemory(HANDLE source, unsigned rounds)
{
    unsigned round;
    long at;
    for (round = 0; round < rounds; round++) {
        SENT_EVENT *event = MakeEvent(source, 0);
        long before;
        BOOL isOver = FALSE;
        Send(event);                                            /* the objects have values from now on */
        for (at = 1; !isOver && at < 3000; at++) {
            MODEL_OBJECT *object = NULL;
            before = g_blocks;
            g_failAt = at;
            if (Send(event)) object = Arrive(&g_sent->Message.Data, SentBytes());
            isOver = g_failAt > 0;                              /* nobody has asked so often */
            g_failAt = 0;
            LetGo(object);
            Check(g_blocks <= before + (long)PROPERTIES_AT_MOST * 40, "blocks that were not given back", (unsigned long)g_blocks);
        }
        Check(isOver, "the last request for memory was reached", (unsigned long)at);
        Check(Send(event), "the event is sent again", round);
        ForgetEvent(event);
    }
}

/* A block written by hand. */
typedef struct { DWORD Words[1024], End; } HAND_MADE;
static EVENT_DATA *DataOf(const HAND_MADE *made)  { return (EVENT_DATA *)made->Words; }
static BYTE       *BytesOf(const HAND_MADE *made) { return (BYTE *)made->Words; }
static DWORD AddText(HAND_MADE *made, const char *text)
{
    DWORD place = made->End, index;
    for (index = 0; text[index] != 0; index++) ((WCHAR *)(BytesOf(made) + place))[index] = (WCHAR)text[index];
    made->End += PIPE_ALIGNED((index + 1) * 2);
    DataOf(made)->Bytes = made->End;
    return place;
}
static void Begin(HAND_MADE *made, DWORD count)
{
    memset(made, 0, sizeof(*made));
    DataOf(made)->PropertyCount = count;
    made->End = EVENT_DATA_BYTES(count);
    DataOf(made)->ClassName = AddText(made, "Klass");
}
static void AddValue(HAND_MADE *made, DWORD index, LONG type, const void *value, DWORD count, DWORD bytes)
{
    DATA_PROPERTY *property = &DataOf(made)->Property[index];
    property->Type = type;
    property->Name = AddText(made, "Name");
    property->Value = made->End;
    property->Count = count;
    property->Bytes = bytes;
    memcpy(BytesOf(made) + made->End, value, bytes);
    made->End += PIPE_ALIGNED(bytes) + 8;
    DataOf(made)->Bytes = made->End;
}
static BOOL IsGood(const HAND_MADE *made)
{
    EVENT_DATA *copy = CopyOfBlock(DataOf(made), made->End);
    BOOL isGood = IsEventData(copy, made->End);
    free(copy);
    return isGood;
}

static void CheckHostileBlocks(void)
{
    static const WCHAR twoTexts[] = { 'a', 0, 'b', 0 };
    DWORD number[2] = { 5, 0 };
    BYTE carried[WMI_OBJECT_HEAD_BYTES + 8];
    HAND_MADE made, inner, *nested;
    DWORD level;

    Begin(&made, 1);
    AddValue(&made, 0, CIM_UINT32_, number, 1, 4);
    Check(IsGood(&made), "a block written by hand is an event", 0);
    DataOf(&made)->Property[0].Count = 2;
    Check(!IsGood(&made), "two numbers where there is one", 0);
    DataOf(&made)->Property[0].Count = 0x40000001;             /* four times this is 4 again */
    DataOf(&made)->Property[0].Type = CIM_UINT32_ | CIM_FLAG_ARRAY_;
    Check(!IsGood(&made), "a count that overflows", 0);
    DataOf(&made)->Property[0].Count = 1;
    Check(IsGood(&made), "a list of one number", 0);
    DataOf(&made)->Property[0].Bytes = 0x7FFFFFFC;
    Check(!IsGood(&made), "a value longer than the block", 0);
    DataOf(&made)->Property[0].Bytes = 4;
    DataOf(&made)->Property[0].Value += 4;
    Check(!IsGood(&made), "a value that is not at a multiple of 8", 0);
    DataOf(&made)->Property[0].Value = 0xFFFFFFF8;
    Check(!IsGood(&made), "a value far outside", 0);
    DataOf(&made)->Property[0].Value = 0;
    Check(IsGood(&made), "a property without a value", 0);
    DataOf(&made)->Property[0].Type = 7;
    Check(!IsGood(&made), "a kind there is not", 0);
    DataOf(&made)->Property[0].Type = CIM_OBJECT_ | CIM_FLAG_ARRAY_;
    Check(!IsGood(&made), "a list of objects", 0);
    DataOf(&made)->Property[0].Type = CIM_UINT32_;
    DataOf(&made)->PropertyCount = 0x20000000;
    Check(!IsGood(&made), "more properties than fit", 0);
    DataOf(&made)->PropertyCount = 1;
    DataOf(&made)->ClassName = 4;
    Check(!IsGood(&made), "a class's name in the head", 0);

    /* texts */
    Begin(&made, 1);
    AddValue(&made, 0, CIM_STRING_ | CIM_FLAG_ARRAY_, twoTexts, 2, 8);
    Check(IsGood(&made), "two texts", 0);
    DataOf(&made)->Property[0].Count = 1;
    Check(!IsGood(&made), "a text more than there should be", 0);
    DataOf(&made)->Property[0].Count = 3;
    Check(!IsGood(&made), "a text less than there should be", 0);
    DataOf(&made)->Property[0].Count = 2;
    DataOf(&made)->Property[0].Bytes = 7;
    Check(!IsGood(&made), "half a character", 0);
    DataOf(&made)->Property[0].Bytes = 6;
    Check(!IsGood(&made), "a text without its end", 0);

    /* parts that share their bytes */
    Begin(&made, 2);
    AddValue(&made, 0, CIM_UINT32_, number, 1, 4);
    AddValue(&made, 1, CIM_UINT32_, number, 1, 4);
    Check(IsGood(&made), "two properties", 0);
    DataOf(&made)->Property[1].Value = DataOf(&made)->Property[0].Value;
    Check(!IsGood(&made), "two properties with one value", 0);
    Begin(&made, 1);
    AddValue(&made, 0, CIM_UINT32_, number, 1, 4);
    DataOf(&made)->Property[0].Name = DataOf(&made)->ClassName;
    Check(!IsGood(&made), "a property with the class's name for its own", 0);

    /* objects in objects: each two of the next one, which are one -- 2^12 of them at the end */
    Begin(&inner, 0);
    for (level = 0; level < 12; level++) {
        Begin(&made, 2);
        AddValue(&made, 0, CIM_OBJECT_, inner.Words, 1, inner.End);
        DataOf(&made)->Property[1] = DataOf(&made)->Property[0];
        DataOf(&made)->Property[1].Name = AddText(&made, "Name");
        inner = made;
        Check(!IsGood(&made), "an object two properties share", level);
    }
    Begin(&made, 1);
    AddValue(&made, 0, CIM_OBJECT_, made.Words, 1, made.End);
    DataOf(&made)->Property[0].Value = 0;
    Check(IsGood(&made), "an object that is not there", 0);
    DataOf(&made)->Property[0].Value = 8;                      /* somewhere in the block's own head */
    Check(!IsGood(&made), "an object that is its own event", 0);

    /* as deep as it may be, and one deeper */
    nested = (HAND_MADE *)calloc(2, sizeof(*nested));
    Begin(&nested[0], 0);
    for (level = 1; level <= 17; level++) {
        Begin(&nested[level & 1], 1);
        AddValue(&nested[level & 1], 0, CIM_OBJECT_, nested[(level - 1) & 1].Words, 1, nested[(level - 1) & 1].End);
        Check(IsGood(&nested[level & 1]) == (level <= 16), "objects in objects", level);
    }
    free(nested);

    /* an object of WMI's */
    memcpy(carried, kWmiObjectHead, WMI_OBJECT_HEAD_BYTES);
    memset(carried + WMI_OBJECT_HEAD_BYTES, 1, 8);
    Begin(&made, 1);
    AddValue(&made, 0, CIM_WMI_OBJECT_, carried, 1, sizeof(carried));
    Check(IsGood(&made), "an object that COM carries whole", 0);
    BytesOf(&made)[DataOf(&made)->Property[0].Value + 4] = 1;                /* OBJREF_STANDARD */
    Check(!IsGood(&made), "a reference to an object elsewhere", 0);
    BytesOf(&made)[DataOf(&made)->Property[0].Value + 4] = 4;
    BytesOf(&made)[DataOf(&made)->Property[0].Value + 24]++;
    Check(!IsGood(&made), "an object another class would make", 0);
    BytesOf(&made)[DataOf(&made)->Property[0].Value + 24]--;
    DataOf(&made)->Property[0].Bytes = 40;
    Check(!IsGood(&made), "an object without its data", 0);
}

/* What the format says, and values that are not there. */
static void CheckFormats(HANDLE source)
{
    static const WCHAR className[] = L"Klass", format[] = L"A!s!  B!u! C!I64d! D!c[]! E!O! ";
    static const LPCWSTR bad[] = { L"A!s! A!u!", L"A!x!", L"_A!s!", L"A_!s!", L"1A!s!", L"A!s", L"A", L"A!I64!", L"A!!" };
    static const WCHAR text[] = L"text", nameA[] = L"A", nameE[] = L"E";
    static const BYTE letters[] = { 1, 2, 3 };
    HANDLE object = WmiCreateObjectWithFormat(source, className, 0, format);
    MODEL_OBJECT *arrived;
    unsigned index;
    Check(object != NULL, "an object with a format", 0);
    if (object == NULL) return;
    Check(WmiSetAndCommitObject(object, 0, text, 7u, -8ll, letters, 3u, NULL), "values like printf's", 0);
    arrived = Arrive(&g_sent->Message.Data, SentBytes());
    Check(arrived != NULL && PropertyOf(arrived, nameA) != NULL && IsSameText(PropertyOf(arrived, nameA)->Value.Text, text) &&
          PropertyOf(arrived, nameE)->Value.Kind == VT_NULL_, "they arrive", 0);
    LetGo(arrived);
    g_hasCom = 0;
    Check(!WmiSetAndCommitObject(object, 0, text, 7u, -8ll, letters, 3u, &g_hasCom), "an object of WMI's in a program without COM", 0);
    g_hasCom = 1;
    Check(WmiCommitObject(object), "the former values are still there", 0);
    arrived = Arrive(&g_sent->Message.Data, SentBytes());
    Check(arrived != NULL && IsSameText(PropertyOf(arrived, nameA)->Value.Text, text), "... and arrive", 0);
    LetGo(arrived);
    g_isWanted = 0;
    Check(!WmiCommitObject(object), "nobody listens", 0);
    Check(WmiSetAndCommitObject(object, 1, NULL), "nobody listens, and the values are not looked at", 0);
    g_isWanted = 1;
    WmiDestroyObject(object);
    Check(!WmiCommitObject(NULL), "no object", 0);
    for (index = 0; index < sizeof(bad) / sizeof(bad[0]); index++)
        Check(WmiCreateObjectWithFormat(source, className, 0, bad[index]) == NULL, "a format that is none", index);
}

/*---------------------------------------------------------------------------
  Names, which are the same in every language (exwminame.h).
---------------------------------------------------------------------------*/
static void CheckNames(void)
{
    static const struct { LPCWSTR One, Other; BOOL IsSame; } names[] = {
        { L"Win32_Process", L"WIN32_PROCESS", TRUE }, { L"", L"", TRUE }, { L"Priority", L"Priorit", FALSE }, { L"Priorit", L"Priority", FALSE },
        { L"", L"a", FALSE }, { L"@a", L"`a", FALSE }, { L"[", L"{", FALSE }, { L"Gr\u00F6\u00DFe", L"GR\u00D6\u00DFE", TRUE },
        { L"\u00D7", L"\u00F7", FALSE }, { L"\u0130d", L"id", FALSE }, { L"\u0131d", L"Id", FALSE },       /* Turkish: neither is an I */
    };
    DWORD index;
    for (index = 0; index < sizeof(names) / sizeof(names[0]); index++)
        Check(ExWmiSameName(names[index].One, names[index].Other) == names[index].IsSame, "two names", index);
}

int main(int argumentCount, char **arguments)
{
    unsigned rounds = argumentCount > 1 ? (unsigned)atoi(arguments[1]) : 200;
    clock_t begun = clock();
    HANDLE source;
    g_random = argumentCount > 2 ? (unsigned)atoi(arguments[2]) : 1;
    CheckNames();
    source = WmiEventSourceConnect(L"root\\cimv2", L"Provider", FALSE, 0, 0, NULL, NULL);
    CheckFormats(source);
    CheckHostileBlocks();
    CheckEventsOfChance(source, rounds);
    CheckWithoutMemory(source, rounds / 20 + 1);
    GiveBlock(g_sent);
    Check(g_blocks == 0, "every block of memory has been given back", (unsigned long)g_blocks);
    Check(clock() - begun < 120 * CLOCKS_PER_SEC, "no block took long", (unsigned long)((clock() - begun) / CLOCKS_PER_SEC));
    printf("RESULT %lu %lu\n", g_checks, g_failures);
    return 0;
}
