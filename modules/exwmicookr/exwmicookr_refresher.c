/*===========================================================================
  exwmicookr_refresher.c -- the instances of the formatted classes: made of the
                            raw data, and brought up to date again and again.

  A program that watches counters puts objects or whole classes into a refresher
  (IWbemRefresher) and calls Refresh as often as it wants to look. WMI's
  refresher loads the provider into the program and asks it for a refresher of
  its own; that is the one here. It holds another refresher of WMI's with the raw
  objects and classes, refreshes that one, and makes the formatted instances of
  what is there then. The instances stay the same objects all the time; those of a
  class come and go with the raw ones, and the program's set is told of it.

  A single question (a query) has no refresher. ReadClass takes the raw data from
  the namespace two times, SAMPLE_INTERVAL_MS apart, when there is an answer that
  is made of two samples. (Windows XP waits as long, but for the class of the
  processors only, and for the others it takes the difference of two moments that
  lie next to each other.)
===========================================================================*/
#include "exwmicookr.h"

__declspec(dllimport) HRESULT WINAPI CoCreateInstance(const EXWMI_GUID *classId, PVOID outer, DWORD context, const EXWMI_GUID *interfaceId,
                                                      PVOID *object);
#define CLSCTX_INPROC_SERVER_   1u

#define SAMPLE_INTERVAL_MS      500u
#define NAME_CHARACTERS         512             /* of most; a longer one is read another way */
#define OBJECTS_AT_ONCE         64u

static const EXWMI_GUID kClsidRefresher = EXWMI_CLSID_WBEM_REFRESHER;
static const EXWMI_GUID kIidConfiguration = EXWMI_IID_REFRESHER_CONFIGURATION;

/*---------------------------------------------------------------------------
  A set of instances.
---------------------------------------------------------------------------*/
/* The property "Name" of a raw instance, in `room` or, when it is too long for
   that, in *made, which the caller frees. */
static LPCWSTR ReadName(const FORMATTED_CLASS *formatted, OBJECT_ACCESS *raw, WCHAR *room, BSTR *made)
{
    WMI_VALUE value;
    LONG bytes = 0;
    *made = NULL;
    room[0] = 0;
    if (!formatted->HasName) return NULL;
    if (raw->Methods->ReadPropertyValue(raw, formatted->RawNameHandle, NAME_CHARACTERS * sizeof(WCHAR), &bytes, (BYTE *)room) !=
        WBEM_E_BUFFER_TOO_SMALL_) {
        room[NAME_CHARACTERS - 1] = 0;
        return room;
    }
    room[0] = 0;
    VariantInit(&value);
    if (EXWMI_FAILED(((WBEM_OBJECT *)raw)->Methods->Get((WBEM_OBJECT *)raw, L"Name", 0, &value, NULL, NULL)) || value.Kind != VT_BSTR_) {
        VariantClear(&value);
        return room;
    }
    *made = value.Text;
    return value.Text;
}

static DWORD SumOf(LPCWSTR name)
{
    DWORD sum = 5381;
    if (name != NULL) while (*name != 0) sum = sum * 33 + *name++;
    return sum;
}

static BOOL IsSame(LPCWSTR first, LPCWSTR second)
{
    if (first == NULL || second == NULL) return first == second;
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}

/* An instance of the set's class with this name and nothing else in it yet. */
static HRESULT MakeInstance(FORMATTED_SET *set, LPCWSTR name, FORMATTED_INSTANCE **made)
{
    WBEM_OBJECT *definition = set->Class->Definition, *object = NULL;
    FORMATTED_INSTANCE *instance = (FORMATTED_INSTANCE *)Allocate(sizeof(*instance) + set->Class->SamplesOfAll * sizeof(SAMPLE));
    HRESULT result;

    *made = NULL;
    if (instance == NULL) return WBEM_E_OUT_OF_MEMORY_;
    result = definition->Methods->SpawnInstance(definition, 0, &object);
    if (EXWMI_SUCCEEDED(result) && name != NULL) {
        WMI_VALUE value;
        instance->Name = SysAllocString(name);
        instance->NameSum = SumOf(name);
        value.Kind = VT_BSTR_;
        value.Text = instance->Name;
        result = instance->Name == NULL ? WBEM_E_OUT_OF_MEMORY_ : object->Methods->Put(object, L"Name", 0, &value, 0);
    }
    if (EXWMI_SUCCEEDED(result)) result = object->Methods->QueryInterface(object, &kIidObjectAccess, (PVOID *)&instance->Object);
    Release(object);
    if (EXWMI_FAILED(result)) {
        SysFreeString(instance->Name);
        Free(instance);
        return result;
    }
    instance->Id = ++set->NextId;
    *made = instance;
    return S_OK_;
}

static void FreeInstance(FORMATTED_INSTANCE *instance)
{
    Release(instance->Object);
    SysFreeString(instance->Name);
    Free(instance);
}

/* The instance with this name that no raw one has been found for in this round.
   (Two processes of a name are told apart by their order.) */
static FORMATTED_INSTANCE *FindInstance(FORMATTED_SET *set, LPCWSTR name)
{
    DWORD sum = SumOf(name);
    FORMATTED_INSTANCE *instance;
    for (instance = set->First; instance != NULL; instance = instance->Next)
        if (!instance->IsSeen && (name == NULL || (instance->NameSum == sum && IsSame(instance->Name, name)))) return instance;
    return NULL;
}

HRESULT UpdateSet(FORMATTED_SET *set, OBJECT_ACCESS **raw, DWORD count)
{
    WCHAR room[NAME_CHARACTERS];
    FORMATTED_INSTANCE *instance, **link, *last = NULL;
    HRESULT result = S_OK_;
    DWORD index;

    for (instance = set->First; instance != NULL; instance = instance->Next) { instance->IsSeen = FALSE; last = instance; }
    for (index = 0; index < count; index++) {
        BSTR longName;
        LPCWSTR name = ReadName(set->Class, raw[index], room, &longName);
        instance = FindInstance(set, name);
        if (instance == NULL && EXWMI_SUCCEEDED(result = MakeInstance(set, name, &instance))) {
            if (last != NULL) last->Next = instance;
            else set->First = instance;
            last = instance;
            if (set->ShownIn != NULL)
                set->ShownIn->Methods->AddObjects(set->ShownIn, 0, 1, &instance->Id, &instance->Object);
        }
        SysFreeString(longName);
        if (instance == NULL) break;
        instance->IsSeen = TRUE;
        TakeSamples(set->Class, raw[index], instance->Samples, instance->Taken, instance->Object);
        instance->Taken++;
    }
    if (EXWMI_FAILED(result)) return result;            /* what was not reached is not gone */
    for (link = &set->First; (instance = *link) != NULL;) {
        if (instance->IsSeen) {
            link = &instance->Next;
            continue;
        }
        *link = instance->Next;
        if (set->ShownIn != NULL) set->ShownIn->Methods->RemoveObjects(set->ShownIn, 0, 1, &instance->Id);
        FreeInstance(instance);
    }
    return S_OK_;
}

void EmptySet(FORMATTED_SET *set)
{
    FORMATTED_INSTANCE *instance, *next;
    for (instance = set->First; instance != NULL; instance = next) {
        next = instance->Next;
        FreeInstance(instance);
    }
    set->First = NULL;
    Release(set->ShownIn);
    set->ShownIn = NULL;
    if (set->Class != NULL) ReleaseFormattedClass(set->Class);
    set->Class = NULL;
}

/*---------------------------------------------------------------------------
  One question.
---------------------------------------------------------------------------*/
/* Every raw instance there is now goes into the set. */
static HRESULT ReadOnce(WBEM_SERVICES *services, PVOID context, FORMATTED_SET *set)
{
    WBEM_ENUMERATOR *enumerator = NULL;
    WBEM_OBJECT *objects[OBJECTS_AT_ONCE];
    OBJECT_ACCESS **raw = NULL, **more;
    DWORD count = 0, room = 0, index;
    ULONG returned;
    HRESULT result = services->Methods->CreateInstanceEnum(services, set->Class->RawName, 0x30 /* forward only, return at once */, context,
                                                           (PVOID *)&enumerator);
    while (EXWMI_SUCCEEDED(result)) {
        returned = 0;
        result = enumerator->Methods->Next(enumerator, -1 /* WBEM_INFINITE */, OBJECTS_AT_ONCE, objects, &returned);
        if (EXWMI_SUCCEEDED(result) && count + returned > room) {
            more = (OBJECT_ACCESS **)Allocate((room + 8 * OBJECTS_AT_ONCE) * sizeof(*more));
            if (more == NULL) {
                result = WBEM_E_OUT_OF_MEMORY_;
            } else {
                for (index = 0; index < count; index++) more[index] = raw[index];
                Free(raw);
                raw = more;
                room += 8 * OBJECTS_AT_ONCE;
            }
        }
        for (index = 0; index < returned; index++) {
            if (EXWMI_SUCCEEDED(result) &&
                EXWMI_SUCCEEDED(objects[index]->Methods->QueryInterface(objects[index], &kIidObjectAccess, (PVOID *)&raw[count]))) count++;
            Release(objects[index]);
        }
        if (result != S_OK_) break;                     /* S_FALSE: these were the last */
    }
    Release(enumerator);
    if (EXWMI_SUCCEEDED(result)) result = UpdateSet(set, raw, count);
    for (index = 0; index < count; index++) Release(raw[index]);
    Free(raw);
    return result;
}

HRESULT ReadClass(WBEM_SERVICES *services, LPCWSTR className, PVOID context, FORMATTED_SET *set)
{
    HRESULT result;
    Clear(set, sizeof(*set));
    result = LoadFormattedClass(services, className, context, &set->Class);
    if (EXWMI_SUCCEEDED(result)) result = ReadOnce(services, context, set);
    if (EXWMI_SUCCEEDED(result) && set->Class->NeedsTwoSamples && set->First != NULL) {
        Sleep(SAMPLE_INTERVAL_MS);
        result = ReadOnce(services, context, set);
    }
    if (EXWMI_FAILED(result)) EmptySet(set);
    return result;
}

/*---------------------------------------------------------------------------
  The refresher.
---------------------------------------------------------------------------*/
/* What a program has put in: a class, or one object of it. */
typedef struct _ENTRY {
    struct _ENTRY *Next;
    LONG           Id, RawId;
    FORMATTED_SET  Set;
    REFRESHED_SET *RawSet;                      /* a class's raw instances */
    OBJECT_ACCESS *RawObject;                   /* or the one raw instance */
} ENTRY;

typedef struct {
    REFRESHER                Interface;
    LONG volatile            References;
    CRITICAL_SECTION_        Lock;
    REFRESHER               *Raw;               /* WMI's refresher with the raw data    */
    REFRESHER_CONFIGURATION *Configuration;     /* ... by which things are put into it  */
    ENTRY                   *First;
    LONG                     NextId;
} OWN_REFRESHER;

static void FreeEntry(ENTRY *entry)
{
    EmptySet(&entry->Set);
    Release(entry->RawSet);
    Release(entry->RawObject);
    Free(entry);
}

static HRESULT WINAPI RefresherQueryInterface(REFRESHER *self, const EXWMI_GUID *interfaceId, PVOID *object)
{
    if (object == NULL) return E_POINTER_;
    *object = NULL;
    if (!ExWmiSameGuid(interfaceId, &kIidUnknown) && !ExWmiSameGuid(interfaceId, &kIidRefresher)) return E_NOINTERFACE_;
    *object = self;
    self->Methods->AddRef(self);
    return S_OK_;
}

static ULONG WINAPI RefresherAddRef(REFRESHER *self) { return (ULONG)InterlockedIncrement(&((OWN_REFRESHER *)self)->References); }

static ULONG WINAPI RefresherRelease(REFRESHER *self)
{
    OWN_REFRESHER *own = (OWN_REFRESHER *)self;
    LONG remaining = InterlockedDecrement(&own->References);
    ENTRY *entry, *next;
    if (remaining != 0) return (ULONG)remaining;
    for (entry = own->First; entry != NULL; entry = next) {
        next = entry->Next;
        FreeEntry(entry);
    }
    Release(own->Configuration);
    Release(own->Raw);
    DeleteCriticalSection(own->Lock);
    Free(own);
    InterlockedDecrement(&g_liveObjects);
    return 0;
}

/* The raw instances of a class, all of them; the caller releases them and frees the list. */
static HRESULT GetRawObjects(REFRESHED_SET *set, OBJECT_ACCESS ***objects, ULONG *count)
{
    HRESULT result = WBEM_E_BUFFER_TOO_SMALL_;
    ULONG room = 32, returned = 0;
    *objects = NULL;
    *count = 0;
    while (result == WBEM_E_BUFFER_TOO_SMALL_) {
        Free(*objects);
        *objects = (OBJECT_ACCESS **)Allocate(room * sizeof(**objects));
        if (*objects == NULL) return WBEM_E_OUT_OF_MEMORY_;
        result = set->Methods->GetObjects(set, 0, room, *objects, &returned);
        /* there may be more of them by the next try */
        room = (returned > room ? returned : room) + 32;
    }
    if (EXWMI_SUCCEEDED(result)) *count = returned;
    return result;
}

static HRESULT WINAPI RefresherRefresh(REFRESHER *self, LONG flags)
{
    OWN_REFRESHER *own = (OWN_REFRESHER *)self;
    HRESULT result, one;
    ENTRY *entry;

    EnterCriticalSection(own->Lock);
    result = own->Raw->Methods->Refresh(own->Raw, flags);
    if (EXWMI_SUCCEEDED(result)) {
        for (entry = own->First; entry != NULL; entry = entry->Next) {
            if (entry->RawObject != NULL) {
                one = UpdateSet(&entry->Set, &entry->RawObject, 1);
            } else {
                OBJECT_ACCESS **raw;
                ULONG count, index;
                one = GetRawObjects(entry->RawSet, &raw, &count);
                if (EXWMI_SUCCEEDED(one)) one = UpdateSet(&entry->Set, raw, count);
                for (index = 0; index < count; index++) Release(raw[index]);
                Free(raw);
            }
            if (EXWMI_FAILED(one)) result = one;
        }
    }
    LeaveCriticalSection(own->Lock);
    return result;
}

static const REFRESHER_METHODS kRefresherMethods = { RefresherQueryInterface, RefresherAddRef, RefresherRelease, RefresherRefresh };

HRESULT MakeRefresher(REFRESHER **refresher)
{
    OWN_REFRESHER *own = (OWN_REFRESHER *)Allocate(sizeof(*own));
    HRESULT result;

    *refresher = NULL;
    if (own == NULL) return WBEM_E_OUT_OF_MEMORY_;
    own->Interface.Methods = &kRefresherMethods;
    own->References = 1;
    InitializeCriticalSection(own->Lock);
    InterlockedIncrement(&g_liveObjects);
    result = CoCreateInstance(&kClsidRefresher, NULL, CLSCTX_INPROC_SERVER_, &kIidRefresher, (PVOID *)&own->Raw);
    if (EXWMI_SUCCEEDED(result)) result = own->Raw->Methods->QueryInterface(own->Raw, &kIidConfiguration, (PVOID *)&own->Configuration);
    if (EXWMI_FAILED(result)) {
        RefresherRelease(&own->Interface);
        return result;
    }
    *refresher = &own->Interface;
    return S_OK_;
}

/* Whether a refresher a program gives is one of this file's. */
static OWN_REFRESHER *OwnOf(REFRESHER *refresher)
{
    return refresher != NULL && refresher->Methods == &kRefresherMethods ? (OWN_REFRESHER *)refresher : NULL;
}

static void Enter(OWN_REFRESHER *own, ENTRY *entry, LONG *id)
{
    ENTRY **link = &own->First;
    while (*link != NULL) link = &(*link)->Next;
    entry->Id = ++own->NextId;
    if (id != NULL) *id = entry->Id;
    *link = entry;
}

HRESULT RefreshClass(REFRESHER *refresher, WBEM_SERVICES *services, LPCWSTR className, PVOID context, REFRESHED_SET *set, LONG *id)
{
    OWN_REFRESHER *own = OwnOf(refresher);
    ENTRY *entry;
    HRESULT result;

    if (own == NULL || services == NULL || className == NULL || set == NULL) return WBEM_E_INVALID_PARAMETER_;
    entry = (ENTRY *)Allocate(sizeof(*entry));
    if (entry == NULL) return WBEM_E_OUT_OF_MEMORY_;
    EnterCriticalSection(own->Lock);
    result = LoadFormattedClass(services, className, context, &entry->Set.Class);
    if (EXWMI_SUCCEEDED(result))
        result = own->Configuration->Methods->AddEnum(own->Configuration, services, entry->Set.Class->RawName, 0, context, &entry->RawSet,
                                                      &entry->RawId);
    if (EXWMI_SUCCEEDED(result)) {
        entry->Set.ShownIn = set;
        set->Methods->AddRef(set);
        Enter(own, entry, id);
    } else {
        FreeEntry(entry);
    }
    LeaveCriticalSection(own->Lock);
    return result;
}

/* The raw object's path: the formatted object's with the raw class in place of its
   own, Win32_PerfRawData_X.Name="0" for Win32_PerfFormattedData_X.Name="0". */
static BSTR PathOfRaw(const FORMATTED_CLASS *formatted, LPCWSTR relativePath)
{
    WCHAR *path, *at;
    BSTR text;
    DWORD classCharacters = 0;
    LPCWSTR from;
    while (relativePath[classCharacters] != 0 && relativePath[classCharacters] != '.' && relativePath[classCharacters] != '=') classCharacters++;
    path = (WCHAR *)Allocate((lstrlenW(formatted->RawName) + lstrlenW(relativePath + classCharacters) + 1) * sizeof(WCHAR));
    if (path == NULL) return NULL;
    at = path;
    for (from = formatted->RawName; *from != 0;) *at++ = *from++;
    for (from = relativePath + classCharacters; *from != 0;) *at++ = *from++;
    text = SysAllocString(path);
    Free(path);
    return text;
}

HRESULT RefreshObject(REFRESHER *refresher, WBEM_SERVICES *services, OBJECT_ACCESS *object, PVOID context, OBJECT_ACCESS **refreshed, LONG *id)
{
    OWN_REFRESHER *own = OwnOf(refresher);
    WBEM_OBJECT *asObject = (WBEM_OBJECT *)object, *raw = NULL;
    FORMATTED_INSTANCE *instance = NULL;
    WMI_VALUE className, relativePath, name;
    ENTRY *entry;
    BSTR path;
    HRESULT result;

    if (own == NULL || services == NULL || object == NULL || refreshed == NULL) return WBEM_E_INVALID_PARAMETER_;
    *refreshed = NULL;
    entry = (ENTRY *)Allocate(sizeof(*entry));
    if (entry == NULL) return WBEM_E_OUT_OF_MEMORY_;
    VariantInit(&className);
    VariantInit(&relativePath);
    VariantInit(&name);
    EnterCriticalSection(own->Lock);
    result = asObject->Methods->Get(asObject, L"__CLASS", 0, &className, NULL, NULL);
    if (EXWMI_SUCCEEDED(result)) result = asObject->Methods->Get(asObject, L"__RELPATH", 0, &relativePath, NULL, NULL);
    if (EXWMI_SUCCEEDED(result) && (className.Kind != VT_BSTR_ || relativePath.Kind != VT_BSTR_)) result = WBEM_E_INVALID_PARAMETER_;
    if (EXWMI_SUCCEEDED(result)) result = LoadFormattedClass(services, className.Text, context, &entry->Set.Class);
    if (EXWMI_SUCCEEDED(result)) {
        path = PathOfRaw(entry->Set.Class, relativePath.Text);
        result = path == NULL ? WBEM_E_OUT_OF_MEMORY_
                              : own->Configuration->Methods->AddObjectByPath(own->Configuration, services, path, 0, context, &raw, &entry->RawId);
        SysFreeString(path);
    }
    if (EXWMI_SUCCEEDED(result)) {
        result = raw->Methods->QueryInterface(raw, &kIidObjectAccess, (PVOID *)&entry->RawObject);
        if (EXWMI_SUCCEEDED(result) && entry->Set.Class->HasName) {
            result = asObject->Methods->Get(asObject, L"Name", 0, &name, NULL, NULL);
            if (EXWMI_SUCCEEDED(result) && name.Kind != VT_BSTR_) result = WBEM_E_INVALID_PARAMETER_;
        }
        if (EXWMI_SUCCEEDED(result)) result = MakeInstance(&entry->Set, entry->Set.Class->HasName ? name.Text : NULL, &instance);
        if (EXWMI_FAILED(result)) own->Configuration->Methods->Remove(own->Configuration, entry->RawId, 0);
    }
    if (EXWMI_SUCCEEDED(result)) {
        entry->Set.Class->HasName = FALSE;              /* there is one, whatever the raw object says it is called */
        entry->Set.First = instance;
        *refreshed = instance->Object;
        instance->Object->Methods->OfTheObject.AddRef((WBEM_OBJECT *)instance->Object);
        Enter(own, entry, id);
    } else {
        FreeEntry(entry);
    }
    LeaveCriticalSection(own->Lock);
    VariantClear(&name);
    VariantClear(&relativePath);
    VariantClear(&className);
    Release(raw);
    return result;
}

HRESULT StopRefreshing(REFRESHER *refresher, LONG id)
{
    OWN_REFRESHER *own = OwnOf(refresher);
    ENTRY **link, *entry;
    if (own == NULL) return WBEM_E_INVALID_PARAMETER_;
    EnterCriticalSection(own->Lock);
    for (link = &own->First; (entry = *link) != NULL && entry->Id != id;) link = &entry->Next;
    if (entry != NULL) {
        *link = entry->Next;
        own->Configuration->Methods->Remove(own->Configuration, entry->RawId, 0);
        FreeEntry(entry);
    }
    LeaveCriticalSection(own->Lock);
    return entry != NULL ? S_OK_ : WBEM_E_NOT_FOUND_;
}
