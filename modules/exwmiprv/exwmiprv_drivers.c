/*===========================================================================
  exwmiprv_drivers.c -- the host's own provider: drivers' methods that take or
                        give back a list.

  WHY
  ---
  A driver offers WMI its data and its commands in blocks, each with a GUID. A
  class of the namespace root\wmi with the same GUID says what is in the block,
  and WMI's provider for drivers (wmiprov.dll) puts the two together: it writes a
  method's parameters into memory one behind the other, sends them to the driver
  with the method's number, and takes those that come back out of what the driver
  has written.

  A parameter may be a list; the qualifier WmiSizeIs names the one that has its
  length. Windows 2000's provider cannot do that. It has the qualifiers of a
  property looked up in WMI's database, under the name of the class the property
  is of -- and the parameters of every method are of one class, __PARAMETERS, which
  has no properties there. So a list is taken for one of length 0: one that goes in
  makes the call fail, and one that comes back is missing without a word. No driver
  of Windows 2000 has such a method. Windows XP's disk.sys has two, ReadLogSectors
  and WriteLogSectors, and so have the disks here (modules/exntos/exntos_diskwmi.c).

  WHAT WINDOWS XP DOES (wmiprov.dll 5.1.2600.5512, read with its symbols)
  ----------------------------------------------------------------------
  Its provider reads the qualifiers of the parameters themselves. The rest is as on
  Windows 2000; what a driver's error is to WMI is ResultOf below.
  (WriteLogSectors does not work there either: the list is compared with a length
  that is not known yet, and every call ends with WBEM_E_INVALID_PARAMETER.)

  HOW IT IS DONE HERE
  -------------------
  A provider for the classes that name it in their class file (modules/exwmiprv/
  xpdrivers.mof, "ExWrapperDriverMethods"); all others stay with Windows 2000's. It
  asks the driver under the identity of the program that asks WMI, as Windows
  2000's does. It lists a class's instances, finds one by its path and calls its
  methods; nothing in these classes can be written.

  How a block or the parameters of a call lie in memory (LAYOUT): in the order of
  their numbers -- the qualifier WmiDataId, for a parameter without it the number the
  compiler of class files gives each (ID) --, each at a multiple of its own size. The
  types are the whole numbers of up to 32 bits, booleans and lists of bytes: those
  of the classes it serves.
===========================================================================*/
#include "exwmiprv.h"

__declspec(dllimport) HRESULT    WINAPI CoImpersonateClient(void);
__declspec(dllimport) HRESULT    WINAPI CoRevertToSelf(void);
__declspec(dllimport) HRESULT    WINAPI CLSIDFromString(LPCWSTR text, EXWMI_GUID *classId);
__declspec(dllimport) void       WINAPI VariantInit(WMI_VALUE *value);
__declspec(dllimport) HRESULT    WINAPI VariantClear(WMI_VALUE *value);
__declspec(dllimport) WMI_ARRAY *WINAPI SafeArrayCreateVector(WORD kind, LONG lowestIndex, ULONG count);
/* Drivers' data; advapi32.dll has them on both systems. */
__declspec(dllimport) ULONG      WINAPI WmiOpenBlock(const EXWMI_GUID *guid, DWORD access, HANDLE *block);
__declspec(dllimport) ULONG      WINAPI WmiCloseBlock(HANDLE block);
__declspec(dllimport) ULONG      WINAPI WmiQueryAllDataW(HANDLE block, DWORD *bytes, PVOID answer);
__declspec(dllimport) ULONG      WINAPI WmiQuerySingleInstanceW(HANDLE block, LPCWSTR instance, DWORD *bytes, PVOID answer);
__declspec(dllimport) ULONG      WINAPI WmiExecuteMethodW(HANDLE block, LPCWSTR instance, DWORD method, DWORD inputBytes,
                                                          const void *input, DWORD *outputBytes, PVOID output);

#define WMIGUID_QUERY_                  0x0001UL
#define WMIGUID_EXECUTE_                0x0010UL
#define WBEM_FLAG_NONSYSTEM_ONLY_       0x40L
#define WBEM_S_INITIALIZED_             0L

#define WBEM_E_FAILED_                  ((HRESULT)0x80041001L)
#define WBEM_E_ACCESS_DENIED_           ((HRESULT)0x80041003L)
#define WBEM_E_NOT_AVAILABLE_           ((HRESULT)0x80041009L)
#define WBEM_E_INVALID_OBJECT_          ((HRESULT)0x8004100FL)
#define WBEM_E_INVALID_CLASS_           ((HRESULT)0x80041010L)
#define WBEM_E_INVALID_OPERATION_       ((HRESULT)0x80041016L)
#define WBEM_E_READ_ONLY_               ((HRESULT)0x80041023L)
#define WBEM_E_INVALID_METHOD_          ((HRESULT)0x8004102EL)
#define WBEM_E_INVALID_OBJECT_PATH_     ((HRESULT)0x8004103AL)

#define ERROR_INVALID_FUNCTION_         1u
#define ERROR_FILE_NOT_FOUND_           2u
#define ERROR_ACCESS_DENIED_            5u
#define ERROR_INVALID_HANDLE_           6u
#define ERROR_NOT_ENOUGH_MEMORY_        8u
#define ERROR_INVALID_DATA_             13u
#define ERROR_NOT_SUPPORTED_            50u
#define ERROR_INVALID_PARAMETER_        87u
#define ERROR_INSUFFICIENT_BUFFER_      122u
#define ERROR_INVALID_OWNER_            1307u
#define ERROR_INVALID_PRIMARY_GROUP_    1308u
#define ERROR_WMI_GUID_NOT_FOUND_       4200u
#define ERROR_WMI_INSTANCE_NOT_FOUND_   4201u
#define ERROR_WMI_GUID_DISCONNECTED_    4207u
#define ERROR_WMI_ALREADY_ENABLED_      4208u           /* "the data block has already been enabled or disabled" */
#define ERROR_WMI_DP_FAILED_            4209u           /* the driver could not do it                           */
#define ERROR_WMI_READ_ONLY_            4213u

static PVOID Allocate(SIZE_T bytes) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY_, bytes); }
static void  Free(PVOID memory)     { if (memory != NULL) HeapFree(GetProcessHeap(), 0, memory); }
static void  Release(PVOID object)  { if (object != NULL) ((COM_UNKNOWN *)object)->Methods->Release((COM_UNKNOWN *)object); }

/* What a driver's error is to WMI: Windows XP's own list. */
static HRESULT ResultOf(DWORD error)
{
    switch (error) {
        case 0:
        case ERROR_FILE_NOT_FOUND_:         return S_OK_;
        case ERROR_INVALID_FUNCTION_:
        case ERROR_NOT_SUPPORTED_:
        case ERROR_WMI_GUID_NOT_FOUND_:
        case ERROR_WMI_INSTANCE_NOT_FOUND_:
        case ERROR_WMI_GUID_DISCONNECTED_:
        case ERROR_WMI_ALREADY_ENABLED_:    return WBEM_E_NOT_SUPPORTED_;
        case ERROR_ACCESS_DENIED_:
        case ERROR_INVALID_OWNER_:
        case ERROR_INVALID_PRIMARY_GROUP_:  return WBEM_E_ACCESS_DENIED_;
        case ERROR_INVALID_HANDLE_:         return WBEM_E_NOT_AVAILABLE_;
        case ERROR_INVALID_DATA_:
        case ERROR_INVALID_PARAMETER_:      return WBEM_E_INVALID_PARAMETER_;
        case ERROR_NOT_ENOUGH_MEMORY_:      return WBEM_E_OUT_OF_MEMORY_;
        case ERROR_WMI_DP_FAILED_:          return WBEM_E_INVALID_OPERATION_;
        case ERROR_WMI_READ_ONLY_:          return WBEM_E_READ_ONLY_;
        default:                            return WBEM_E_FAILED_;
    }
}

/*---------------------------------------------------------------------------
  Qualifiers.
---------------------------------------------------------------------------*/
static BOOL NumberQualifier(QUALIFIER_SET *qualifiers, LPCWSTR name, DWORD *number)
{
    WMI_VALUE value;
    BOOL isNumber;
    VariantInit(&value);
    if (EXWMI_FAILED(qualifiers->Methods->Get(qualifiers, name, 0, &value, NULL))) return FALSE;
    isNumber = value.Kind == VT_I4_;
    if (isNumber) *number = (DWORD)value.Number;
    VariantClear(&value);
    return isNumber;
}

/* A text, the caller's to free, or NULL. */
static BSTR TextQualifier(QUALIFIER_SET *qualifiers, LPCWSTR name)
{
    WMI_VALUE value;
    VariantInit(&value);
    if (EXWMI_FAILED(qualifiers->Methods->Get(qualifiers, name, 0, &value, NULL))) return NULL;
    if (value.Kind == VT_BSTR_) return value.Text;
    VariantClear(&value);
    return NULL;
}

/*---------------------------------------------------------------------------
  How a block, or a call's parameters, lie in memory.
---------------------------------------------------------------------------*/
#define ITEMS_AT_MOST                   32u
#define CIM_LIST                        0x2000L         /* CIM_FLAG_ARRAY, beside the elements' type */

/* The types there are, their size and the kind of VARIANT WMI has them in. */
static const struct { LONG CimType; DWORD Bytes; WORD Kind; } kTypes[] = {
    { 16, 1, VT_I2_ },                          /* CIM_SINT8   */
    { 17, 1, VT_UI1_ },                         /* CIM_UINT8   */
    { 11, 1, VT_BOOL_ },                        /* CIM_BOOLEAN */
    { 2,  2, VT_I2_ },                          /* CIM_SINT16  */
    { 18, 2, VT_I4_ },                          /* CIM_UINT16  */
    { 3,  4, VT_I4_ },                          /* CIM_SINT32  */
    { 19, 4, VT_I4_ },                          /* CIM_UINT32  */
};
#define TYPES                           (sizeof(kTypes) / sizeof(kTypes[0]))
#define CIM_UINT8_                      17L

typedef struct {
    BSTR  Name;
    DWORD Number;                               /* its place among the others                      */
    BOOL  IsList;                               /* of bytes                                       */
    DWORD Type;                                 /* in kTypes                                      */
    DWORD FixedLength;                          /* of a list (MAX) ...                            */
    BSTR  LengthIn;                             /* ... or the item that has it (WmiSizeIs)        */
} ITEM;
typedef struct { DWORD Count; ITEM Item[ITEMS_AT_MOST]; } LAYOUT;

static void ForgetLayout(LAYOUT *layout)
{
    while (layout->Count > 0) {
        ITEM *item = &layout->Item[--layout->Count];
        SysFreeString(item->Name);
        SysFreeString(item->LengthIn);
    }
}

/* What the qualifiers say about a property: FALSE when it is none of the block's. */
static BOOL ReadItemQualifiers(WBEM_OBJECT *definition, LPCWSTR name, ITEM *item)
{
    QUALIFIER_SET *qualifiers = NULL;
    BOOL isNumbered;
    if (EXWMI_FAILED(definition->Methods->GetPropertyQualifierSet(definition, name, (PVOID *)&qualifiers))) return FALSE;
    isNumbered = NumberQualifier(qualifiers, L"WmiDataId", &item->Number) || NumberQualifier(qualifiers, L"ID", &item->Number);
    if (isNumbered && item->IsList && !NumberQualifier(qualifiers, L"MAX", &item->FixedLength))
        item->LengthIn = TextQualifier(qualifiers, L"WmiSizeIs");
    qualifiers->Methods->Release(qualifiers);
    return isNumbered;
}

/* `item` at its place in the layout, which has room for it. */
static void Insert(LAYOUT *layout, const ITEM *item)
{
    DWORD place = layout->Count++;
    for (; place > 0 && layout->Item[place - 1].Number > item->Number; place--) layout->Item[place] = layout->Item[place - 1];
    layout->Item[place] = *item;
}

/* The items of a class, or of the object with a method's parameters; `definition`
   may be NULL: a method without parameters. */
static HRESULT ReadLayout(WBEM_OBJECT *definition, LAYOUT *layout)
{
    HRESULT result;
    layout->Count = 0;
    if (definition == NULL) return S_OK_;
    result = definition->Methods->BeginEnumeration(definition, WBEM_FLAG_NONSYSTEM_ONLY_);
    while (EXWMI_SUCCEEDED(result)) {
        ITEM item = { 0 };
        LONG cimType = 0;
        result = definition->Methods->Next(definition, 0, &item.Name, NULL, &cimType, NULL);
        if (result != S_OK_) break;
        item.IsList = (cimType & CIM_LIST) != 0;
        if (!ReadItemQualifiers(definition, item.Name, &item)) {
            SysFreeString(item.Name);
            continue;
        }
        while (item.Type < TYPES && kTypes[item.Type].CimType != (cimType & ~CIM_LIST)) item.Type++;
        if (layout->Count == ITEMS_AT_MOST || item.Type == TYPES || (item.IsList && kTypes[item.Type].CimType != CIM_UINT8_)) {
            SysFreeString(item.Name);
            SysFreeString(item.LengthIn);
            result = WBEM_E_NOT_SUPPORTED_;
        } else {
            Insert(layout, &item);
        }
    }
    definition->Methods->EndEnumeration(definition);
    if (EXWMI_FAILED(result)) {
        ForgetLayout(layout);
        return result;
    }
    return S_OK_;
}

static DWORD AlignedFor(DWORD offset, const ITEM *item)
{
    DWORD bytes = kTypes[item->Type].Bytes;
    return (offset + bytes - 1) / bytes * bytes;
}

/* A number or a boolean of an object; one without a value is 0. */
static DWORD NumberIn(WBEM_OBJECT *object, LPCWSTR name)
{
    WMI_VALUE value;
    DWORD number = 0;
    VariantInit(&value);
    if (EXWMI_FAILED(object->Methods->Get(object, name, 0, &value, NULL, NULL))) return 0;
    switch (value.Kind) {
        case VT_I4_:   number = (DWORD)value.Number; break;
        case VT_I2_:   number = (DWORD)(LONG)value.Truth; break;
        case VT_UI1_:  number = value.Bytes[0]; break;
        case VT_BOOL_: number = value.Truth != 0; break;
        default:       break;
    }
    VariantClear(&value);
    return number;
}

/* The items of `object` written into `block`, or only counted while that is NULL.
   Returns how many bytes they take. */
static HRESULT WriteItems(const LAYOUT *layout, WBEM_OBJECT *object, BYTE *block, DWORD *bytes)
{
    DWORD offset = 0, index, count;
    for (index = 0; index < layout->Count; index++) {
        const ITEM *item = &layout->Item[index];
        offset = AlignedFor(offset, item);
        if (!item->IsList) {
            DWORD number = NumberIn(object, item->Name), size = kTypes[item->Type].Bytes, byte;
            for (byte = 0; block != NULL && byte < size; byte++) block[offset + byte] = (BYTE)(number >> 8 * byte);
            offset += size;
        } else {
            DWORD length = item->LengthIn != NULL ? NumberIn(object, item->LengthIn) : item->FixedLength;
            WMI_VALUE value;
            BOOL fits;
            VariantInit(&value);
            fits = EXWMI_SUCCEEDED(object->Methods->Get(object, item->Name, 0, &value, NULL, NULL)) &&
                   (value.Kind == (VT_ARRAY_ | VT_UI1_) ? value.Array->Count : 0) == length;
            for (count = 0; fits && block != NULL && count < length; count++) block[offset + count] = ((const BYTE *)value.Array->Data)[count];
            VariantClear(&value);
            if (!fits) return WBEM_E_INVALID_PARAMETER_;        /* a list of another length than was said */
            offset += length;
        }
    }
    *bytes = offset;
    return S_OK_;
}

static HRESULT PutBytes(WBEM_OBJECT *object, const ITEM *item, const BYTE *bytes, DWORD length)
{
    WMI_VALUE value;
    HRESULT result;
    DWORD index;
    VariantInit(&value);
    value.Array = SafeArrayCreateVector(VT_UI1_, 0, length);
    if (value.Array == NULL) return WBEM_E_OUT_OF_MEMORY_;
    value.Kind = VT_ARRAY_ | VT_UI1_;
    for (index = 0; index < length; index++) ((BYTE *)value.Array->Data)[index] = bytes[index];
    result = object->Methods->Put(object, item->Name, 0, &value, 0);
    VariantClear(&value);
    return result;
}

static HRESULT PutNumber(WBEM_OBJECT *object, const ITEM *item, const BYTE *bytes)
{
    DWORD size = kTypes[item->Type].Bytes, number = 0, byte;
    WMI_VALUE value;
    for (byte = 0; byte < size; byte++) number |= (DWORD)bytes[byte] << 8 * byte;
    VariantInit(&value);
    value.Kind = kTypes[item->Type].Kind;
    if (value.Kind == VT_BOOL_) value.Truth = number != 0 ? -1 : 0;
    else if (value.Kind == VT_UI1_) value.Bytes[0] = (BYTE)number;
    else if (value.Kind == VT_I2_) value.Truth = size == 1 ? (SHORT)(signed char)number : (SHORT)number;
    else value.Number = (LONG)number;
    return object->Methods->Put(object, item->Name, 0, &value, 0);
}

/* The items in `block` put into `object`. */
static HRESULT ReadItems(const LAYOUT *layout, const BYTE *block, DWORD bytes, WBEM_OBJECT *object)
{
    HRESULT result = S_OK_;
    DWORD offset = 0, index;
    for (index = 0; index < layout->Count && EXWMI_SUCCEEDED(result); index++) {
        const ITEM *item = &layout->Item[index];
        DWORD length = !item->IsList ? kTypes[item->Type].Bytes
                                     : item->LengthIn != NULL ? NumberIn(object, item->LengthIn) : item->FixedLength;
        offset = AlignedFor(offset, item);
        if (offset > bytes || length > bytes - offset) return WBEM_E_INVALID_OBJECT_;       /* the driver gave less */
        result = item->IsList ? PutBytes(object, item, block + offset, length) : PutNumber(object, item, block + offset);
        offset += length;
    }
    return result;
}

/*---------------------------------------------------------------------------
  A driver's answers (wmistr.h).
---------------------------------------------------------------------------*/
typedef struct {                                /* WNODE_HEADER */
    DWORD      Bytes, ProviderId, Version;
    DWORD      NextOffset;                      /* the next answer, from this one's start; 0: the last */
    DWORD      Time[2];
    EXWMI_GUID Guid;
    DWORD      ClientContext, Flags;
} NODE;
typedef struct {                                /* WNODE_ALL_DATA */
    NODE  Node;
    DWORD DataOffset, InstanceCount;
    DWORD NameOffsetsOffset;                    /* a list of offsets: a counted text for each instance */
    union {
        DWORD FixedBytes;                       /* NODE_HAS_ONE_SIZE: each instance's, at multiples of 8 */
        struct { DWORD Offset, Bytes; } Data[1];
    };
} ALL_INSTANCES;
typedef struct {                                /* WNODE_SINGLE_INSTANCE */
    NODE  Node;
    DWORD NameOffset, InstanceIndex, DataOffset, DataBytes;
} ONE_INSTANCE;
#define NODE_HAS_ONE_SIZE               0x00000010UL    /* WNODE_FLAG_FIXED_INSTANCE_SIZE */

/* What a driver is asked. */
typedef struct {
    EXWMI_GUID  Block;
    DWORD       Access;
    LPCWSTR     Instance;                       /* NULL: all of them                          */
    DWORD       Method;                         /* 0: the data                                */
    const BYTE *Input;                          /* the method's parameters                    */
    DWORD       InputBytes;
    BYTE       *Answer;                         /* the caller's to free; NULL after an error  */
    DWORD       AnswerBytes;
} QUESTION;
#define FIRST_ROOM_BYTES                1024u

/* Returns a Win32 error. */
static DWORD AskDriver(QUESTION *question)
{
    DWORD room = FIRST_ROOM_BYTES, error;
    HANDLE block;
    question->Answer = NULL;
    error = WmiOpenBlock(&question->Block, question->Access, &block);
    if (error != 0) return error;
    for (;;) {
        question->Answer = (BYTE *)Allocate(room);
        if (question->Answer == NULL) {
            error = ERROR_NOT_ENOUGH_MEMORY_;
            break;
        }
        question->AnswerBytes = room;
        if (question->Method != 0)
            error = WmiExecuteMethodW(block, question->Instance, question->Method, question->InputBytes, question->Input,
                                      &question->AnswerBytes, question->Answer);
        else if (question->Instance != NULL)
            error = WmiQuerySingleInstanceW(block, question->Instance, &question->AnswerBytes, question->Answer);
        else
            error = WmiQueryAllDataW(block, &question->AnswerBytes, question->Answer);
        if (error == 0) break;
        Free(question->Answer);
        question->Answer = NULL;
        if (error != ERROR_INSUFFICIENT_BUFFER_ || question->AnswerBytes <= room) break;
        room = question->AnswerBytes;           /* what it needs */
    }
    WmiCloseBlock(block);
    return error;
}

/* The same as the program that asks. */
static HRESULT AskDriverForClient(QUESTION *question)
{
    HRESULT result;
    question->Answer = NULL;
    if (EXWMI_FAILED(CoImpersonateClient())) return WBEM_E_ACCESS_DENIED_;
    result = ResultOf(AskDriver(question));
    CoRevertToSelf();
    return result;
}

/*---------------------------------------------------------------------------
  Classes and instances.
---------------------------------------------------------------------------*/
typedef struct {
    WBEM_OBJECT *Definition;
    EXWMI_GUID   Block;
    LAYOUT       Data;
} DRIVER_CLASS;

static void CloseClass(DRIVER_CLASS *driverClass)
{
    ForgetLayout(&driverClass->Data);
    Release(driverClass->Definition);
}

static HRESULT OpenClass(WBEM_SERVICES *services, LPCWSTR name, PVOID context, DRIVER_CLASS *driverClass)
{
    QUALIFIER_SET *qualifiers = NULL;
    BSTR className = SysAllocString(name), guid = NULL;
    HRESULT result;

    driverClass->Definition = NULL;
    driverClass->Data.Count = 0;
    if (className == NULL) return WBEM_E_OUT_OF_MEMORY_;
    result = services->Methods->GetObject(services, className, 0, context, (PVOID *)&driverClass->Definition, NULL);
    SysFreeString(className);
    if (EXWMI_FAILED(result)) return result;
    result = driverClass->Definition->Methods->GetQualifierSet(driverClass->Definition, (PVOID *)&qualifiers);
    if (EXWMI_SUCCEEDED(result)) {
        guid = TextQualifier(qualifiers, L"Guid");
        if (guid == NULL || EXWMI_FAILED(CLSIDFromString(guid, &driverClass->Block))) result = WBEM_E_INVALID_CLASS_;
        SysFreeString(guid);
        qualifiers->Methods->Release(qualifiers);
    }
    if (EXWMI_SUCCEEDED(result)) result = ReadLayout(driverClass->Definition, &driverClass->Data);
    if (EXWMI_FAILED(result)) CloseClass(driverClass);
    return result;
}

static HRESULT PutValue(WBEM_OBJECT *object, LPCWSTR name, WORD kind, BSTR text)
{
    WMI_VALUE value;
    VariantInit(&value);
    value.Kind = kind;
    if (kind == VT_BSTR_) value.Text = text;
    else value.Truth = -1;
    return object->Methods->Put(object, name, 0, &value, 0);
}

/* The counted text at `offset` in an answer, the caller's to free, or NULL. */
static BSTR NameAt(const NODE *node, DWORD offset)
{
    const BYTE *start = (const BYTE *)node;
    DWORD bytes;
    if (offset > node->Bytes || node->Bytes - offset < sizeof(WORD)) return NULL;
    bytes = *(const WORD *)(start + offset);
    if (bytes > node->Bytes - offset - sizeof(WORD)) return NULL;
    return SysAllocStringLen((LPCWSTR)(start + offset + sizeof(WORD)), bytes / sizeof(WCHAR));
}

/* One instance out of an answer, given to `sink`. */
static HRESULT GiveInstance(const DRIVER_CLASS *driverClass, const NODE *node, DWORD nameOffset, DWORD dataOffset, DWORD dataBytes,
                            WBEM_OBJECT_SINK *sink)
{
    BSTR name = NameAt(node, nameOffset);
    WBEM_OBJECT *instance = NULL;
    HRESULT result;
    if (name == NULL || dataOffset > node->Bytes || dataBytes > node->Bytes - dataOffset) {
        SysFreeString(name);
        return WBEM_E_INVALID_OBJECT_;
    }
    result = driverClass->Definition->Methods->SpawnInstance(driverClass->Definition, 0, &instance);
    if (EXWMI_SUCCEEDED(result)) result = PutValue(instance, L"InstanceName", VT_BSTR_, name);
    if (EXWMI_SUCCEEDED(result)) result = PutValue(instance, L"Active", VT_BOOL_, NULL);
    if (EXWMI_SUCCEEDED(result)) result = ReadItems(&driverClass->Data, (const BYTE *)node + dataOffset, dataBytes, instance);
    if (EXWMI_SUCCEEDED(result)) result = sink->Methods->Indicate(sink, 1, &instance);
    Release(instance);
    SysFreeString(name);
    return result;
}

/* Every instance of one answer. */
static HRESULT GiveInstances(const DRIVER_CLASS *driverClass, const ALL_INSTANCES *all, WBEM_OBJECT_SINK *sink)
{
    const BYTE *start = (const BYTE *)all;
    BOOL isOneSize = (all->Node.Flags & NODE_HAS_ONE_SIZE) != 0;
    DWORD places = (all->Node.Bytes - __builtin_offsetof(ALL_INSTANCES, Data)) / sizeof(all->Data[0]), index;
    HRESULT result = S_OK_;
    if (all->InstanceCount > all->Node.Bytes / sizeof(DWORD) || all->NameOffsetsOffset % sizeof(DWORD) != 0 ||
        all->NameOffsetsOffset > all->Node.Bytes - all->InstanceCount * sizeof(DWORD) || (!isOneSize && all->InstanceCount > places))
        return WBEM_E_INVALID_OBJECT_;
    for (index = 0; index < all->InstanceCount && EXWMI_SUCCEEDED(result); index++) {
        DWORD nameOffset = ((const DWORD *)(start + all->NameOffsetsOffset))[index];
        DWORD dataBytes = isOneSize ? all->FixedBytes : all->Data[index].Bytes;
        DWORD dataOffset = isOneSize ? all->DataOffset + index * ((dataBytes + 7) & ~7UL) : all->Data[index].Offset;
        /* a block without data has no place for it either */
        if (dataBytes == 0) dataOffset = 0;
        result = GiveInstance(driverClass, &all->Node, nameOffset, dataOffset, dataBytes, sink);
    }
    return result;
}

/*---------------------------------------------------------------------------
  Paths: [\\computer\namespace:]Class.InstanceName="...", or Class="...".
---------------------------------------------------------------------------*/
static BOOL ParsePath(LPCWSTR path, BSTR *className, BSTR *instanceName)
{
    LPCWSTR text = path;
    WCHAR *name, quote;
    DWORD length = 0;
    BSTR key;
    BOOL isInstanceName;

    *className = NULL;
    *instanceName = NULL;
    while (text[length] != 0 && text[length] != '.' && text[length] != '=') {
        if (text[length] == ':') {                      /* what stood before is the namespace */
            text += length + 1;
            length = 0;
        } else {
            length++;
        }
    }
    if (length == 0 || text[length] == 0) return FALSE;
    *className = SysAllocStringLen(text, length);
    text += length;
    if (*text == '.') {
        for (length = 0, text++; text[length] != 0 && text[length] != '='; length++) { }
        key = SysAllocStringLen(text, length);
        isInstanceName = key != NULL && lstrcmpiW(key, L"InstanceName") == 0;
        SysFreeString(key);
        if (!isInstanceName) return FALSE;
        text += length;
    }
    if (*text != '=' || (text[1] != '"' && text[1] != '\'')) return FALSE;
    quote = text[1];
    text += 2;
    for (length = 0; text[length] != 0; length++) { }
    name = (WCHAR *)Allocate((length + 1) * sizeof(WCHAR));     /* at most as long as it is written */
    if (name == NULL) return FALSE;
    for (length = 0; *text != 0 && *text != quote; text++) {
        if (*text == '\\' && text[1] != 0) text++;
        name[length++] = *text;
    }
    if (*text == quote) *instanceName = SysAllocStringLen(name, length);
    Free(name);
    return *className != NULL && *instanceName != NULL;
}

/*---------------------------------------------------------------------------
  Requests.
---------------------------------------------------------------------------*/
static HRESULT GiveAll(WBEM_SERVICES *services, LPCWSTR className, PVOID context, WBEM_OBJECT_SINK *sink)
{
    QUESTION question = { { 0 } };
    DRIVER_CLASS driverClass;
    DWORD offset = 0;
    HRESULT result = OpenClass(services, className, context, &driverClass);
    if (EXWMI_FAILED(result)) return result;
    question.Block = driverClass.Block;
    question.Access = WMIGUID_QUERY_;
    result = AskDriverForClient(&question);
    /* one answer for each driver that has the block */
    while (EXWMI_SUCCEEDED(result) && question.Answer != NULL) {
        const ALL_INSTANCES *all = (const ALL_INSTANCES *)(question.Answer + offset);
        DWORD left = question.AnswerBytes - offset;
        if (left < sizeof(ALL_INSTANCES) || all->Node.Bytes < sizeof(ALL_INSTANCES) || all->Node.Bytes > left) {
            result = left < sizeof(NODE) ? S_OK_ : WBEM_E_INVALID_OBJECT_;
            break;
        }
        result = GiveInstances(&driverClass, all, sink);
        if (all->Node.NextOffset == 0 || all->Node.NextOffset >= left) break;
        offset += all->Node.NextOffset;
    }
    Free(question.Answer);
    CloseClass(&driverClass);
    return result;
}

static HRESULT GiveOne(WBEM_SERVICES *services, LPCWSTR path, PVOID context, WBEM_OBJECT_SINK *sink)
{
    QUESTION question = { { 0 } };
    DRIVER_CLASS driverClass;
    BSTR className, instanceName;
    HRESULT result = WBEM_E_INVALID_OBJECT_PATH_;
    if (ParsePath(path, &className, &instanceName)) result = OpenClass(services, className, context, &driverClass);
    if (EXWMI_SUCCEEDED(result)) {
        question.Block = driverClass.Block;
        question.Access = WMIGUID_QUERY_;
        question.Instance = instanceName;
        result = AskDriverForClient(&question);
        if (EXWMI_SUCCEEDED(result)) {
            const ONE_INSTANCE *one = (const ONE_INSTANCE *)question.Answer;
            if (one == NULL) result = WBEM_E_NOT_FOUND_;
            else if (question.AnswerBytes < sizeof(*one) || one->Node.Bytes > question.AnswerBytes) result = WBEM_E_INVALID_OBJECT_;
            else result = GiveInstance(&driverClass, &one->Node, one->NameOffset, one->DataBytes != 0 ? one->DataOffset : 0,
                                       one->DataBytes, sink);
        }
        Free(question.Answer);
        CloseClass(&driverClass);
    }
    SysFreeString(instanceName);
    SysFreeString(className);
    return result;
}

/* The number of a method in its block. */
static HRESULT NumberOfMethod(WBEM_OBJECT *definition, LPCWSTR method, DWORD *number)
{
    QUALIFIER_SET *qualifiers = NULL;
    HRESULT result = definition->Methods->GetMethodQualifierSet(definition, method, (PVOID *)&qualifiers);
    if (EXWMI_FAILED(result)) return result;
    if (!NumberQualifier(qualifiers, L"WmiMethodId", number) || *number == 0) result = WBEM_E_INVALID_METHOD_;
    qualifiers->Methods->Release(qualifiers);
    return result;
}

/* The answer's parameters, given to `sink`. */
static HRESULT GiveOutput(WBEM_OBJECT *definition, const BYTE *block, DWORD bytes, WBEM_OBJECT_SINK *sink)
{
    WBEM_OBJECT *output = NULL;
    LAYOUT layout;
    HRESULT result = ReadLayout(definition, &layout);
    if (EXWMI_FAILED(result)) return result;
    if (layout.Count != 0) {
        result = definition->Methods->SpawnInstance(definition, 0, &output);
        if (EXWMI_SUCCEEDED(result)) result = ReadItems(&layout, block, bytes, output);
        if (EXWMI_SUCCEEDED(result)) result = sink->Methods->Indicate(sink, 1, &output);
        Release(output);
    }
    ForgetLayout(&layout);
    return result;
}

/* The method's parameters as the driver wants them, the caller's to free; NULL
   without any. */
static HRESULT TakeInput(WBEM_OBJECT *definition, WBEM_OBJECT *input, BYTE **block, DWORD *bytes)
{
    LAYOUT layout;
    HRESULT result = ReadLayout(definition, &layout);
    *block = NULL;
    *bytes = 0;
    if (EXWMI_FAILED(result)) return result;
    if (layout.Count != 0) {
        result = input != NULL ? WriteItems(&layout, input, NULL, bytes) : WBEM_E_INVALID_PARAMETER_;
        if (EXWMI_SUCCEEDED(result)) {
            *block = (BYTE *)Allocate(*bytes);
            result = *block != NULL ? WriteItems(&layout, input, *block, bytes) : WBEM_E_OUT_OF_MEMORY_;
        }
    }
    ForgetLayout(&layout);
    return result;
}

static HRESULT CallMethod(WBEM_SERVICES *services, LPCWSTR path, LPCWSTR method, PVOID context, WBEM_OBJECT *input,
                          WBEM_OBJECT_SINK *sink)
{
    QUESTION question = { { 0 } };
    DRIVER_CLASS driverClass;
    WBEM_OBJECT *inputDefinition = NULL, *outputDefinition = NULL;
    BSTR className, instanceName;
    BYTE *parameters = NULL;
    HRESULT result = WBEM_E_INVALID_OBJECT_PATH_;

    if (ParsePath(path, &className, &instanceName)) result = OpenClass(services, className, context, &driverClass);
    if (EXWMI_SUCCEEDED(result)) {
        result = driverClass.Definition->Methods->GetMethod(driverClass.Definition, method, 0, &inputDefinition, &outputDefinition);
        if (EXWMI_SUCCEEDED(result)) result = NumberOfMethod(driverClass.Definition, method, &question.Method);
        if (EXWMI_SUCCEEDED(result)) result = TakeInput(inputDefinition, input, &parameters, &question.InputBytes);
        if (EXWMI_SUCCEEDED(result)) {
            question.Block = driverClass.Block;
            question.Access = WMIGUID_QUERY_ | WMIGUID_EXECUTE_;
            question.Instance = instanceName;
            question.Input = parameters;
            result = AskDriverForClient(&question);
        }
        if (EXWMI_SUCCEEDED(result) && question.Answer != NULL && outputDefinition != NULL)
            result = GiveOutput(outputDefinition, question.Answer, question.AnswerBytes, sink);
        Free(question.Answer);
        Free(parameters);
        Release(outputDefinition);
        Release(inputDefinition);
        CloseClass(&driverClass);
    }
    SysFreeString(instanceName);
    SysFreeString(className);
    return result;
}

/*---------------------------------------------------------------------------
  The provider.
---------------------------------------------------------------------------*/
typedef struct {
    PROVIDER_INIT  Init;
    WBEM_SERVICES  Requests;
    LONG volatile  References;
    WBEM_SERVICES *Namespace;                   /* what it was given at its start */
} DRIVER_PROVIDER;
#define DRIVER_PROVIDER_OF(field, self) ((DRIVER_PROVIDER *)((BYTE *)(self) - __builtin_offsetof(DRIVER_PROVIDER, field)))

static const EXWMI_GUID kIidProviderInit =  { 0x1BE41572, 0x91DD, 0x11D1, { 0xAE, 0xB2, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20 } };
static const EXWMI_GUID kIidServices =      EXWMI_IID_WBEM_SERVICES;
static const EXWMI_GUID kIidClassFactory =  EXWMI_IID_CLASS_FACTORY;

typedef struct _PROVIDER_INIT_SINK PROVIDER_INIT_SINK;                  /* IWbemProviderInitSink */
typedef struct {
    EXWMI_UNKNOWN_METHODS(PROVIDER_INIT_SINK);
    HRESULT (WINAPI *SetStatus)(PROVIDER_INIT_SINK *self, LONG status, LONG flags);
} PROVIDER_INIT_SINK_METHODS;
struct _PROVIDER_INIT_SINK { const PROVIDER_INIT_SINK_METHODS *Methods; };

static HRESULT Interface(DRIVER_PROVIDER *provider, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (ExWmiSameGuid(interfaceId, &kIidUnknown) || ExWmiSameGuid(interfaceId, &kIidProviderInit)) *object = &provider->Init;
    else if (ExWmiSameGuid(interfaceId, &kIidServices)) *object = &provider->Requests;
    else return E_NOINTERFACE_;
    InterlockedIncrement(&provider->References);
    return S_OK_;
}

static ULONG LetGo(DRIVER_PROVIDER *provider)
{
    LONG remaining = InterlockedDecrement(&provider->References);
    if (remaining == 0) {
        Release(provider->Namespace);
        Free(provider);
    }
    return (ULONG)remaining;
}

static HRESULT WINAPI InitQueryInterface(PROVIDER_INIT *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    return Interface(DRIVER_PROVIDER_OF(Init, self), interfaceId, object);
}
static ULONG WINAPI InitAddRef(PROVIDER_INIT *self) { return (ULONG)InterlockedIncrement(&DRIVER_PROVIDER_OF(Init, self)->References); }
static ULONG WINAPI InitRelease(PROVIDER_INIT *self) { return LetGo(DRIVER_PROVIDER_OF(Init, self)); }

static HRESULT WINAPI InitInitialize(PROVIDER_INIT *self, LPWSTR user, LONG flags, LPWSTR namespaceName, LPWSTR locale,
                                     WBEM_SERVICES *services, PVOID context, PVOID initSink)
{
    DRIVER_PROVIDER *provider = DRIVER_PROVIDER_OF(Init, self);
    PROVIDER_INIT_SINK *sink = (PROVIDER_INIT_SINK *)initSink;
    (void)user; (void)flags; (void)namespaceName; (void)locale; (void)context;
    if (services == NULL || provider->Namespace != NULL) return WBEM_E_INVALID_PARAMETER_;
    services->Methods->AddRef(services);
    provider->Namespace = services;
    if (sink != NULL) sink->Methods->SetStatus(sink, WBEM_S_INITIALIZED_, 0);
    return S_OK_;
}

static HRESULT WINAPI RequestsQueryInterface(WBEM_SERVICES *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    return Interface(DRIVER_PROVIDER_OF(Requests, self), interfaceId, object);
}
static ULONG WINAPI RequestsAddRef(WBEM_SERVICES *self) { return (ULONG)InterlockedIncrement(&DRIVER_PROVIDER_OF(Requests, self)->References); }
static ULONG WINAPI RequestsRelease(WBEM_SERVICES *self) { return LetGo(DRIVER_PROVIDER_OF(Requests, self)); }

/* A request is answered before the call returns; its result goes to the sink. */
static HRESULT Finish(WBEM_OBJECT_SINK *sink, HRESULT result)
{
    return sink->Methods->SetStatus(sink, 0, result, NULL, NULL);
}

static HRESULT WINAPI RequestsGetObjectAsync(WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID sink)
{
    WBEM_SERVICES *services = DRIVER_PROVIDER_OF(Requests, self)->Namespace;
    (void)flags;
    if (services == NULL || path == NULL || sink == NULL) return WBEM_E_INVALID_PARAMETER_;
    return Finish((WBEM_OBJECT_SINK *)sink, GiveOne(services, path, context, (WBEM_OBJECT_SINK *)sink));
}

static HRESULT WINAPI RequestsCreateInstanceEnumAsync(WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID sink)
{
    WBEM_SERVICES *services = DRIVER_PROVIDER_OF(Requests, self)->Namespace;
    (void)flags;
    if (services == NULL || className == NULL || sink == NULL) return WBEM_E_INVALID_PARAMETER_;
    return Finish((WBEM_OBJECT_SINK *)sink, GiveAll(services, className, context, (WBEM_OBJECT_SINK *)sink));
}

static HRESULT WINAPI RequestsExecMethodAsync(WBEM_SERVICES *self, BSTR path, BSTR method, LONG flags, PVOID context, PVOID input,
                                              PVOID sink)
{
    WBEM_SERVICES *services = DRIVER_PROVIDER_OF(Requests, self)->Namespace;
    (void)flags;
    if (services == NULL || path == NULL || method == NULL || sink == NULL) return WBEM_E_INVALID_PARAMETER_;
    return Finish((WBEM_OBJECT_SINK *)sink,
                  CallMethod(services, path, method, context, (WBEM_OBJECT *)input, (WBEM_OBJECT_SINK *)sink));
}

/* What the service never asks a provider of instances and methods for. */
#define REFUSED(method, parameters) \
static HRESULT WINAPI Requests##method parameters { return WBEM_E_NOT_SUPPORTED_; }
REFUSED(OpenNamespace, (WBEM_SERVICES *self, BSTR name, LONG flags, PVOID context, WBEM_SERVICES **opened, PVOID *callResult))
REFUSED(CancelAsyncCall, (WBEM_SERVICES *self, PVOID sink))
REFUSED(QueryObjectSink, (WBEM_SERVICES *self, LONG flags, PVOID *sink))
REFUSED(GetObject, (WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID *object, PVOID *callResult))
REFUSED(PutClass, (WBEM_SERVICES *self, PVOID object, LONG flags, PVOID context, PVOID *callResult))
REFUSED(PutClassAsync, (WBEM_SERVICES *self, PVOID object, LONG flags, PVOID context, PVOID sink))
REFUSED(DeleteClass, (WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID *callResult))
REFUSED(DeleteClassAsync, (WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID sink))
REFUSED(CreateClassEnum, (WBEM_SERVICES *self, BSTR superclass, LONG flags, PVOID context, PVOID *enumerator))
REFUSED(CreateClassEnumAsync, (WBEM_SERVICES *self, BSTR superclass, LONG flags, PVOID context, PVOID sink))
REFUSED(PutInstance, (WBEM_SERVICES *self, PVOID instance, LONG flags, PVOID context, PVOID *callResult))
REFUSED(PutInstanceAsync, (WBEM_SERVICES *self, PVOID instance, LONG flags, PVOID context, PVOID sink))
REFUSED(DeleteInstance, (WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID *callResult))
REFUSED(DeleteInstanceAsync, (WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID sink))
REFUSED(CreateInstanceEnum, (WBEM_SERVICES *self, BSTR className, LONG flags, PVOID context, PVOID *enumerator))
REFUSED(ExecQuery, (WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID *enumerator))
REFUSED(ExecQueryAsync, (WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID sink))
REFUSED(ExecNotificationQuery, (WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID *enumerator))
REFUSED(ExecNotificationQueryAsync, (WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID sink))
REFUSED(ExecMethod, (WBEM_SERVICES *self, BSTR path, BSTR method, LONG flags, PVOID context, PVOID input, PVOID *output,
                     PVOID *callResult))

static const PROVIDER_INIT_METHODS kInitMethods = { InitQueryInterface, InitAddRef, InitRelease, InitInitialize };
static const WBEM_SERVICES_METHODS kRequestMethods = {
    RequestsQueryInterface, RequestsAddRef, RequestsRelease,
    RequestsOpenNamespace, RequestsCancelAsyncCall, RequestsQueryObjectSink,
    RequestsGetObject, RequestsGetObjectAsync,
    RequestsPutClass, RequestsPutClassAsync, RequestsDeleteClass, RequestsDeleteClassAsync,
    RequestsCreateClassEnum, RequestsCreateClassEnumAsync,
    RequestsPutInstance, RequestsPutInstanceAsync, RequestsDeleteInstance, RequestsDeleteInstanceAsync,
    RequestsCreateInstanceEnum, RequestsCreateInstanceEnumAsync,
    RequestsExecQuery, RequestsExecQueryAsync, RequestsExecNotificationQuery, RequestsExecNotificationQueryAsync,
    RequestsExecMethod, RequestsExecMethodAsync
};

/*---------------------------------------------------------------------------
  Its class, as a provider's DLL would give it.
---------------------------------------------------------------------------*/
static HRESULT WINAPI FactoryQueryInterface(COM_CLASS_FACTORY *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    *object = ExWmiSameGuid(interfaceId, &kIidUnknown) || ExWmiSameGuid(interfaceId, &kIidClassFactory) ? self : NULL;
    return *object != NULL ? S_OK_ : E_NOINTERFACE_;
}
/* It is there as long as the program. */
static ULONG WINAPI FactoryAddRef(COM_CLASS_FACTORY *self) { (void)self; return 2; }
static ULONG WINAPI FactoryRelease(COM_CLASS_FACTORY *self) { (void)self; return 1; }

static HRESULT WINAPI FactoryCreateInstance(COM_CLASS_FACTORY *self, COM_UNKNOWN *outer, const EXWMI_GUID *interfaceId, PVOID *object)
{
    DRIVER_PROVIDER *provider;
    HRESULT result;
    (void)self;
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (outer != NULL) return CLASS_E_NOAGGREGATION_;
    provider = (DRIVER_PROVIDER *)Allocate(sizeof(*provider));
    if (provider == NULL) return E_OUTOFMEMORY_;
    provider->Init.Methods = &kInitMethods;
    provider->Requests.Methods = &kRequestMethods;
    provider->References = 1;
    result = Interface(provider, interfaceId, object);
    LetGo(provider);
    return result;
}

static HRESULT WINAPI FactoryLockServer(COM_CLASS_FACTORY *self, BOOL lock) { (void)self; (void)lock; return S_OK_; }

HRESULT WINAPI GetOwnProviderClass(const EXWMI_GUID *classId, const EXWMI_GUID *interfaceId, PVOID *object)
{
    static const EXWMI_GUID driverMethods = { 0x06CD0BE4, 0x3BF1, 0x4910, { 0x88, 0xD9, 0xD2, 0x23, 0xCE, 0x2D, 0xF1, 0xBF } };
    static const COM_CLASS_FACTORY_METHODS methods = {
        FactoryQueryInterface, FactoryAddRef, FactoryRelease, FactoryCreateInstance, FactoryLockServer
    };
    static COM_CLASS_FACTORY factory = { &methods };
    if (!ExWmiSameGuid(classId, &driverMethods)) return CLASS_E_CLASSNOTAVAILABLE_;
    return FactoryQueryInterface(&factory, interfaceId, object);
}
