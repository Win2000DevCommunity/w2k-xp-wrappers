/*===========================================================================
  exncobjapi.c -- ncobjapi.dll: WMI events from programs that do not use COM
                  ("non-COM event providers", Windows XP).

  WHY
  ---
  Windows 2000 does not have this library. A program connects to the provider's
  registration (HostingModel "Decoupled:NonCOM"), makes objects for its events from a
  class's name and a list of properties, and sends them with their values as if with
  printf:
      source = WmiEventSourceConnect(L"root\\cimv2", L"My provider", ...);
      event = WmiCreateObjectWithFormat(source, L"MyEvent", 0, L"Name!s! Count!u!");
      WmiSetAndCommitObject(event, WMI_SENDCOMMIT_SET_NOT_REQUIRED, L"disk", 3);

  WHAT WINDOWS XP DOES (ncobjapi.dll 5.1.2600.5512, read with its symbols)
  -----------------------------------------------------------------------
      * A handle is the address of an object; one that is none, or a bad pointer, is
        answered with FALSE or NULL (each function catches the exception).
      * A property's name consists of letters, digits and "_" (every character from
        0x80 on is a letter), begins with a letter, and neither begins nor ends with
        "_"; no name comes twice, in capitals or not.
      * The kinds of a format, between two "!": c, d, i, u, w, b, f, g, s, I64d, I64i,
        I64u, o (another event object), O (an IWbemClassObject), each but the last two
        also as a list with "[]". A list is two arguments: where it is and how many.
      * An event nobody listens for is not sent: WmiCommitObject answers FALSE,
        WmiSetAndCommitObject TRUE; with WMI_SENDCOMMIT_SET_NOT_REQUIRED the values
        are not even looked at.
      * A value stays in the object until another is set.

  HOW IT IS DONE HERE
  -------------------
  The same; what the values become is in exncobjapi_data.c, how they get to WMI in
  exncobjapi_source.c. Everything that comes from the program is read before an object
  is touched, so a bad pointer leaves it as it was.
===========================================================================*/
#include "excore.h"
#include "exncobjapi.h"

__declspec(dllimport) BOOL    WINAPI DisableThreadLibraryCalls(HMODULE module);
#define DLL_PROCESS_ATTACH_             1u

#define EVENT_OBJECT_MARK               0x4F564557UL    /* "WEVO": an object behind a handle */
#define PROPERTIES_AT_FIRST             8u
#define WMI_CREATEOBJ_LOCKABLE_         1u              /* every object here can be used by several threads */
#define WMI_SENDCOMMIT_SET_NOT_REQUIRED_ 1u
#define WMI_USE_VA_LIST_                2u

HMODULE g_module;
int _fltused = 0;                               /* the compiler asks for it in a module that has a float (TakeArgument) */

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH_) {
        g_module = (HMODULE)instance;
        DisableThreadLibraryCalls((HMODULE)instance);
    }
    return TRUE;
}

/*---------------------------------------------------------------------------
  Event objects.
---------------------------------------------------------------------------*/
typedef struct {
    DWORD             Mark;
    SOURCE           *Source;                   /* held                                 */
    EVENT_CLASS      *Class;                    /* the source's                         */
    CRITICAL_SECTION_ Lock;
    PROPERTY         *Properties;
    DWORD             PropertyCount, Capacity;
    WCHAR             ClassName[1];
} EVENT_OBJECT;

static BOOL IsEventObject(const EVENT_OBJECT *object) { return object != NULL && object->Mark == EVENT_OBJECT_MARK; }
static BOOL IsActive(const EVENT_OBJECT *object)      { return IsClassWanted(object->Source, object->Class); }

static void DestroyObject(EVENT_OBJECT *object)
{
    DWORD index;
    object->Mark = 0;
    for (index = 0; index < object->PropertyCount; index++) {
        ReleaseValue(&object->Properties[index]);
        Give(object->Properties[index].Name);
    }
    Give(object->Properties);
    DeleteCriticalSection(object->Lock);
    LetSourceGo(object->Source);
    Give(object);
}

static EVENT_OBJECT *CreateObject(SOURCE *source, LPCWSTR className)
{
    EVENT_OBJECT *object = (EVENT_OBJECT *)Take(sizeof(*object) + TextBytes(className));
    if (object == NULL) return NULL;
    CopyBytes(object->ClassName, className, TextBytes(className));
    object->Class = ClassOfSource(source, object->ClassName);
    if (object->Class == NULL) {
        Give(object);
        return NULL;
    }
    object->Source = source;
    HoldSource(source);
    InitializeCriticalSection(object->Lock);
    object->Mark = EVENT_OBJECT_MARK;
    return object;
}

/*---------------------------------------------------------------------------
  Properties.
---------------------------------------------------------------------------*/
static BOOL IsLetter(WCHAR character)
{
    return character == '_' || (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') ||
           (character > 0x7F && character < 0xFFFE);
}

static BOOL IsPropertyName(LPCWSTR name)
{
    if (!IsLetter(name[0]) || name[0] == '_') return FALSE;
    for (; name[1] != 0; name++) if (!IsLetter(name[1]) && !(name[1] >= '0' && name[1] <= '9')) return FALSE;
    return name[0] != '_';
}

static BOOL HasProperty(const EVENT_OBJECT *object, LPCWSTR name)
{
    DWORD index;
    for (index = 0; index < object->PropertyCount; index++) if (lstrcmpiW(object->Properties[index].Name, name) == 0) return TRUE;
    return FALSE;
}

/* Behind the others, without a value. Its place is put into `index`, when there is one. */
static BOOL AppendProperty(EVENT_OBJECT *object, LPCWSTR name, LONG type, DWORD *index)
{
    DWORD bytes = TextBytes(name), elementBytes;
    WCHAR *ownName;
    BOOL isAdded = FALSE;
    if (!ElementBytesOf(type, &elementBytes)) return FALSE;
    ownName = (WCHAR *)Take(bytes);
    if (ownName == NULL) return FALSE;
    CopyBytes(ownName, name, bytes);
    EnterCriticalSection(object->Lock);
    if (object->PropertyCount == object->Capacity) {
        DWORD capacity = object->Capacity != 0 ? object->Capacity * 2 : PROPERTIES_AT_FIRST;
        PROPERTY *properties = (PROPERTY *)Take(capacity * sizeof(PROPERTY));
        if (properties != NULL) {
            CopyBytes(properties, object->Properties, object->PropertyCount * sizeof(PROPERTY));
            Give(object->Properties);
            object->Properties = properties;
            object->Capacity = capacity;
        }
    }
    if (object->PropertyCount < object->Capacity) {
        object->Properties[object->PropertyCount].Name = ownName;
        object->Properties[object->PropertyCount].Type = type;
        if (index != NULL) *index = object->PropertyCount;
        object->PropertyCount++;
        isAdded = TRUE;
    }
    LeaveCriticalSection(object->Lock);
    if (!isAdded) Give(ownName);
    return isAdded;
}

static BOOL AddProperty(EVENT_OBJECT *object, LPCWSTR name, LONG type, DWORD *index)
{
    return IsPropertyName(name) && !HasProperty(object, name) && AppendProperty(object, name, type, index);
}

/* What stands between two "!" of a format, as a kind of value; 0: nothing Windows XP knows. */
static LONG KindOfFormat(LPCWSTR format, DWORD length)
{
    static const struct { LPCWSTR Format; LONG Type; } kinds[] = {
        { L"c", CIM_UINT8_ }, { L"d", CIM_SINT32_ }, { L"i", CIM_SINT32_ }, { L"u", CIM_UINT32_ }, { L"w", CIM_UINT16_ },
        { L"b", CIM_BOOLEAN_ }, { L"f", CIM_REAL32_ }, { L"g", CIM_REAL64_ }, { L"s", CIM_STRING_ }, { L"I64d", CIM_SINT64_ },
        { L"I64i", CIM_SINT64_ }, { L"I64u", CIM_UINT64_ }, { L"o", CIM_OBJECT_ }, { L"O", CIM_WMI_OBJECT_ },
    };
    LONG list = 0;
    DWORD index, at;
    if (length >= 2 && format[length - 2] == '[' && format[length - 1] == ']') {
        list = CIM_FLAG_ARRAY_;
        length -= 2;
    }
    for (index = 0; index < sizeof(kinds) / sizeof(kinds[0]); index++) {
        for (at = 0; at < length && kinds[index].Format[at] == format[at]; at++) { }
        if (at == length && length != 0 && kinds[index].Format[at] == 0) return kinds[index].Type | list;
    }
    return 0;
}

/* "Name!s! Count!u!": the properties, between blanks. */
static BOOL AddPropertiesOfFormat(EVENT_OBJECT *object, LPCWSTR format)
{
    WCHAR name[MAX_PATH];
    DWORD length;
    LONG type;
    while (*format != 0) {
        LPCWSTR kind;
        if (*format == ' ') {
            format++;
            continue;
        }
        for (length = 0; format[length] != 0 && format[length] != ' ' && format[length] != '!'; length++)
            if (length < MAX_PATH - 1) name[length] = format[length];
        if (format[length] != '!' || length >= MAX_PATH) return FALSE;
        name[length] = 0;
        kind = format + length + 1;
        for (length = 0; kind[length] != 0 && kind[length] != ' ' && kind[length] != '!'; length++) { }
        type = KindOfFormat(kind, length);
        if (kind[length] != '!' || type == 0 || !AddProperty(object, name, type, NULL)) return FALSE;
        for (format = kind + length + 1; *format != 0 && *format != ' '; format++) { }          /* Windows XP looks no further, either */
    }
    return TRUE;
}

/*---------------------------------------------------------------------------
  Values: the arguments behind WmiSetAndCommitObject's first two.
---------------------------------------------------------------------------*/
static BOOL TakeBytes(PROPERTY *value, const void *bytes, DWORD count, DWORD byteCount)
{
    value->Value = (BYTE *)Take(byteCount + sizeof(WCHAR));     /* an empty list is a value, too */
    if (value->Value == NULL) return FALSE;
    CopyBytes(value->Value, bytes, byteCount);
    value->Count = count;
    value->Bytes = byteCount;
    value->HasValue = TRUE;
    return TRUE;
}

static BOOL TakeTexts(PROPERTY *value, const LPCWSTR *texts, DWORD count)
{
    DWORD bytes = 0, index;
    for (index = 0; index < count; index++) bytes += TextBytes(texts[index]);
    value->Value = (BYTE *)Take(bytes + sizeof(WCHAR));
    if (value->Value == NULL) return FALSE;
    value->HasValue = TRUE;
    value->Count = count;
    for (index = 0; index < count; index++) {
        CopyBytes(value->Value + value->Bytes, texts[index], TextBytes(texts[index]));
        value->Bytes += TextBytes(texts[index]);
    }
    return TRUE;
}

/* What another event object holds now. */
static BOOL TakeNested(PROPERTY *value, EVENT_OBJECT *nested)
{
    EVENT_DATA *data;
    if (!IsEventObject(nested)) return FALSE;
    EnterCriticalSection(nested->Lock);
    data = MakeEventData(nested->ClassName, nested->Properties, nested->PropertyCount);
    LeaveCriticalSection(nested->Lock);
    if (data == NULL) return FALSE;
    value->Value = (BYTE *)data;
    value->Bytes = data->Bytes;
    value->Count = 1;
    value->HasValue = TRUE;
    return TRUE;
}

/* A copy: the program may go on with its own. */
static BOOL TakeWmiObject(PROPERTY *value, WBEM_OBJECT *object)
{
    WBEM_OBJECT *copy;
    if (EXWMI_FAILED(object->Methods->Clone(object, &copy))) return FALSE;
    if (TakeBytes(value, &copy, 1, sizeof(copy))) return TRUE;
    ReleaseUnknown(copy);
    return FALSE;
}

/* A property's value out of the arguments, which `arguments` leaves behind it. FALSE: there
   is no such value, or no memory for it. */
static BOOL TakeArgument(PROPERTY *value, BYTE **arguments)
{
    BYTE *argument = *arguments;
    PVOID pointer = *(PVOID *)argument;
    DWORD elementBytes, count;
    float narrow;
    ElementBytesOf(value->Type, &elementBytes);
    if ((value->Type & CIM_FLAG_ARRAY_) != 0) {
        count = *(DWORD *)(argument + sizeof(PVOID));
        *arguments = argument + 2 * sizeof(DWORD);
        if (pointer == NULL) return TRUE;                       /* no value */
        return elementBytes != 0 ? TakeBytes(value, pointer, count, count * elementBytes) : TakeTexts(value, (const LPCWSTR *)pointer, count);
    }
    if (value->Type == CIM_REAL32_) {                           /* comes as a double, like every float in C */
        *arguments = argument + sizeof(double);
        narrow = (float)*(double *)argument;
        return TakeBytes(value, &narrow, 1, sizeof(narrow));
    }
    if (elementBytes != 0) {
        *arguments = argument + (elementBytes > sizeof(DWORD) ? elementBytes : sizeof(DWORD));
        return TakeBytes(value, argument, 1, elementBytes);
    }
    *arguments = argument + sizeof(PVOID);
    if (pointer == NULL) return TRUE;
    if (value->Type == CIM_OBJECT_) return TakeNested(value, (EVENT_OBJECT *)pointer);
    if (value->Type == CIM_WMI_OBJECT_) return TakeWmiObject(value, (WBEM_OBJECT *)pointer);
    return TakeTexts(value, (const LPCWSTR *)&pointer, 1);
}

/* The values take the places of the object's, which go into `values`. */
static void ExchangeValues(EVENT_OBJECT *object, PROPERTY *values, DWORD count)
{
    DWORD index;
    EnterCriticalSection(object->Lock);
    for (index = 0; index < count; index++) {
        PROPERTY *property = &object->Properties[index], former = *property;
        property->HasValue = values[index].HasValue;
        property->Count = values[index].Count;
        property->Bytes = values[index].Bytes;
        property->Value = values[index].Value;
        values[index] = former;
    }
    LeaveCriticalSection(object->Lock);
}

static BOOL SendObject(EVENT_OBJECT *object)
{
    EVENT_DATA *data;
    if (!IsActive(object)) return FALSE;
    EnterCriticalSection(object->Lock);
    data = MakeEventData(object->ClassName, object->Properties, object->PropertyCount);
    LeaveCriticalSection(object->Lock);
    return data != NULL && SendEventData(object->Source, data);
}

/*---------------------------------------------------------------------------
  The functions. Each runs its part under an exception handler (ExCoreGuardedCall).
---------------------------------------------------------------------------*/
typedef struct {
    HANDLE         Handle;                      /* a source or an event object           */
    LPCWSTR        Name;                        /* of a class or a property              */
    DWORD          Flags;
    LPCWSTR        Format;
    DWORD          Count;                       /* properties, with their names and kinds */
    const LPCWSTR *Names;
    const LONG    *Types;
    DWORD         *Index;
    BYTE          *Arguments;
    EVENT_OBJECT  *Object;                      /* one that is being made                */
    PROPERTY      *Values;                      /* what has been read of the arguments   */
    BOOL           IsDone;
} CALL;

static BOOL Run(void (__cdecl *routine)(void *), CALL *call) { return ExCoreGuardedCall(routine, call) == 0 && call->IsDone; }

static void __cdecl CreateGuarded(void *argument)
{
    CALL *call = (CALL *)argument;
    DWORD index;
    if (call->Handle == NULL || call->Name == NULL || (call->Flags & ~WMI_CREATEOBJ_LOCKABLE_) != 0) return;
    call->Object = CreateObject((SOURCE *)call->Handle, call->Name);
    if (call->Object == NULL) return;
    /* as Windows XP: names that come with the object are taken as they are */
    for (index = 0; index < call->Count; index++) if (!AppendProperty(call->Object, call->Names[index], call->Types[index], NULL)) return;
    call->IsDone = call->Format == NULL || AddPropertiesOfFormat(call->Object, call->Format);
}

static HANDLE Create(CALL *call)
{
    if (Run(CreateGuarded, call)) return call->Object;
    if (call->Object != NULL) DestroyObject(call->Object);
    return NULL;
}

HANDLE WINAPI WmiCreateObject(HANDLE source, LPCWSTR className, DWORD flags)
{
    CALL call = { .Handle = source, .Name = className, .Flags = flags };
    return Create(&call);
}

HANDLE WINAPI WmiCreateObjectWithProps(HANDLE source, LPCWSTR className, DWORD flags, DWORD propertyCount, const LPCWSTR *names,
                                       const LONG *types)
{
    CALL call = { .Handle = source, .Name = className, .Flags = flags, .Count = propertyCount, .Names = names, .Types = types };
    return Create(&call);
}

HANDLE WINAPI WmiCreateObjectWithFormat(HANDLE source, LPCWSTR className, DWORD flags, LPCWSTR format)
{
    CALL call = { .Handle = source, .Name = className, .Flags = flags, .Format = format };
    return format != NULL ? Create(&call) : NULL;
}

static void __cdecl DestroyGuarded(void *argument)
{
    CALL *call = (CALL *)argument;
    if (!IsEventObject((EVENT_OBJECT *)call->Handle)) return;
    DestroyObject((EVENT_OBJECT *)call->Handle);
    call->IsDone = TRUE;
}

BOOL WINAPI WmiDestroyObject(HANDLE object)
{
    CALL call = { .Handle = object };
    return Run(DestroyGuarded, &call);
}

static void __cdecl AddGuarded(void *argument)
{
    CALL *call = (CALL *)argument;
    if (!IsEventObject((EVENT_OBJECT *)call->Handle) || call->Name == NULL) return;
    call->IsDone = AddProperty((EVENT_OBJECT *)call->Handle, call->Name, *call->Types, call->Index);
}

BOOL WINAPI WmiAddObjectProp(HANDLE object, LPCWSTR name, LONG type, DWORD *index)
{
    CALL call = { .Handle = object, .Name = name, .Types = &type, .Index = index };
    return Run(AddGuarded, &call);
}

static void __cdecl IsActiveGuarded(void *argument)
{
    CALL *call = (CALL *)argument;
    call->IsDone = IsEventObject((EVENT_OBJECT *)call->Handle) && IsActive((EVENT_OBJECT *)call->Handle);
}

BOOL WINAPI WmiIsObjectActive(HANDLE object)
{
    CALL call = { .Handle = object };
    return Run(IsActiveGuarded, &call);
}

static void __cdecl CommitGuarded(void *argument)
{
    CALL *call = (CALL *)argument;
    call->IsDone = IsEventObject((EVENT_OBJECT *)call->Handle) && SendObject((EVENT_OBJECT *)call->Handle);
}

BOOL WINAPI WmiCommitObject(HANDLE object)
{
    CALL call = { .Handle = object };
    return Run(CommitGuarded, &call);
}

/* The arguments' values, for as many properties as the object has; those read so far are in
   the call when one is bad. */
static void __cdecl ReadGuarded(void *argument)
{
    CALL *call = (CALL *)argument;
    EVENT_OBJECT *object = (EVENT_OBJECT *)call->Handle;
    DWORD index;
    if ((call->Flags & WMI_USE_VA_LIST_) != 0) call->Arguments = **(BYTE ***)call->Arguments;       /* the argument is a "va_list *" */
    for (index = 0; index < call->Count; index++) {
        call->Values[index].Type = object->Properties[index].Type;
        if (!TakeArgument(&call->Values[index], &call->Arguments)) return;
    }
    call->IsDone = TRUE;
}

static void __cdecl LookAtObjectGuarded(void *argument)
{
    CALL *call = (CALL *)argument;
    call->IsDone = IsEventObject((EVENT_OBJECT *)call->Handle);
    if (call->IsDone) call->Count = ((EVENT_OBJECT *)call->Handle)->PropertyCount;
}

BOOL __cdecl WmiSetAndCommitObject(HANDLE handle, DWORD flags, ...)
{
    EVENT_OBJECT *object = (EVENT_OBJECT *)handle;
    CALL call = { .Handle = handle, .Flags = flags };
    __builtin_va_list arguments;                                /* the address of the first */
    BOOL isActive, isSet;
    DWORD index;
    if ((flags & ~(WMI_SENDCOMMIT_SET_NOT_REQUIRED_ | WMI_USE_VA_LIST_)) != 0 || !Run(LookAtObjectGuarded, &call)) return FALSE;
    isActive = IsActive(object);
    if (!isActive && (flags & WMI_SENDCOMMIT_SET_NOT_REQUIRED_) != 0) return TRUE;
    call.Values = (PROPERTY *)Take(call.Count * sizeof(PROPERTY) + 1);
    if (call.Values == NULL) return FALSE;
    __builtin_va_start(arguments, flags);
    call.Arguments = (BYTE *)arguments;
    call.IsDone = FALSE;
    isSet = Run(ReadGuarded, &call);
    __builtin_va_end(arguments);
    if (isSet) ExchangeValues(object, call.Values, call.Count);
    for (index = 0; index < call.Count; index++) ReleaseValue(&call.Values[index]);
    Give(call.Values);
    if (isSet && isActive) SendObject(object);
    return isSet;
}

typedef struct {
    LPCWSTR               Namespace, Provider;
    BOOL                  IsBatched;
    DWORD                 BufferBytes, Latency;
    PVOID                 User;
    EVENT_SOURCE_CALLBACK Callback;
    SOURCE               *Source;
} CONNECTION;

static void __cdecl ConnectGuarded(void *argument)
{
    CONNECTION *wanted = (CONNECTION *)argument;
    wanted->Source = OpenSource(wanted->Namespace, wanted->Provider, wanted->IsBatched, wanted->BufferBytes, wanted->Latency, wanted->User,
                                wanted->Callback);
}

HANDLE WINAPI WmiEventSourceConnect(LPCWSTR namespaceName, LPCWSTR provider, BOOL isBatched, DWORD bufferBytes, DWORD latency, PVOID user,
                                    EVENT_SOURCE_CALLBACK callback)
{
    CONNECTION wanted = { namespaceName, provider, isBatched, bufferBytes, latency, user, callback, NULL };
    if (namespaceName == NULL || provider == NULL) return NULL;
    return ExCoreGuardedCall(ConnectGuarded, &wanted) == 0 ? wanted.Source : NULL;
}

static void __cdecl DisconnectGuarded(void *argument)
{
    SOURCE *source = (SOURCE *)((CALL *)argument)->Handle;
    CloseSource(source);
    LetSourceGo(source);
}

void WINAPI WmiEventSourceDisconnect(HANDLE source)
{
    CALL call = { .Handle = source };
    if (source != NULL) Run(DisconnectGuarded, &call);
}
