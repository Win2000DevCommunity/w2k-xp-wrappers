/*===========================================================================
  exwbem_writtenclass_hostdriver.c -- classes of events that a program writes
  (modules/exwbem/exwbem_writtenclass.c, with exwbem_eventclasses.c), on the build host:
  exwbem_writtenclass_hosttest.py builds this and runs it under the sanitizers.

  The modules are part of this file. Around them is a model of a class -- its name, the one
  above it, and its properties with the class each is from -- and of the two who know classes:
  the service, and wbemcomn.dll, which can put a class under another one.

  Usage:  driver ROUNDS SEED        lines "FAIL ..." for what is wrong, and in the end
                                    "RESULT checks failures"
===========================================================================*/
#include "exwbem_threads_hostmodel.h"
#include "exwmiclient.h"
#include "../../modules/exwbem/exwbem_eventclasses.c"
#include "../../modules/exwbem/exwbem_writtenclass.c"

#define PROPERTIES_AT_MOST  6
#define IN_THE_WAY          ((HRESULT)0x8004101EL)      /* any error */

typedef struct { LPCWSTR Name, Origin; } MODEL_PROPERTY;
typedef struct {
    WBEM_OBJECT    Object;
    LONG           References;
    LPCWSTR        Name, Above;
    BOOL           IsEvent, IsOfAnotherLibrary;
    int            PropertyCount;
    MODEL_PROPERTY Properties[PROPERTIES_AT_MOST];
} MODEL_CLASS;
static const WBEM_OBJECT_METHODS kClassMethods;
BOOL volatile g_hasOwnProvider;
static BOOL   g_cannotCopy;

static BOOL IsSame(LPCWSTR one, LPCWSTR other) { return LengthOf(one) == LengthOf(other) && memcmp(one, other, LengthOf(one) * sizeof(WCHAR)) == 0; }

static MODEL_CLASS *MakeClass(LPCWSTR name, LPCWSTR above, BOOL isEvent)
{
    MODEL_CLASS *class = (MODEL_CLASS *)TakeMemory(sizeof(*class));
    class->Object.Methods = &kClassMethods;
    class->References = 1;
    class->Name = name;
    class->Above = above;
    class->IsEvent = isEvent;
    return class;
}
static MODEL_CLASS *WithProperty(MODEL_CLASS *class, LPCWSTR name, LPCWSTR origin)
{
    if (class->PropertyCount == PROPERTIES_AT_MOST) abort();
    class->Properties[class->PropertyCount].Name = name;
    class->Properties[class->PropertyCount++].Origin = origin;
    return class;
}
static MODEL_CLASS *WithBoth(MODEL_CLASS *class, LPCWSTR origin) { return WithProperty(WithProperty(class, L"TIME_CREATED", origin), L"SECURITY_DESCRIPTOR", origin); }
static int PlaceOf(const MODEL_CLASS *class, LPCWSTR name)
{
    int index;
    for (index = 0; index < class->PropertyCount && !IsSame(class->Properties[index].Name, name); index++) { }
    return index < class->PropertyCount ? index : -1;
}

static ULONG ClassAddRef(WBEM_OBJECT *self) { return (ULONG)++((MODEL_CLASS *)self)->References; }
static ULONG ClassRelease(WBEM_OBJECT *self)
{
    LONG left = --((MODEL_CLASS *)self)->References;
    if (left == 0) GiveMemory(self);
    return (ULONG)left;
}
static HRESULT ClassClone(WBEM_OBJECT *self, WBEM_OBJECT **copy)
{
    MODEL_CLASS *made;
    if (g_cannotCopy) return WBEM_E_OUT_OF_MEMORY_;
    made = MakeClass(NULL, NULL, FALSE);
    *made = *(MODEL_CLASS *)self;
    made->References = 1;
    *copy = &made->Object;
    return S_OK_;
}
static HRESULT ClassPut(WBEM_OBJECT *self, LPCWSTR name, LONG flags, WMI_VALUE *value, LONG type)
{
    (void)flags; (void)value; (void)type;
    WithProperty((MODEL_CLASS *)self, name, ((MODEL_CLASS *)self)->Name);
    return S_OK_;
}
/* Only what is the class's own can be taken out. */
static HRESULT ClassDelete(WBEM_OBJECT *self, LPCWSTR name)
{
    MODEL_CLASS *class = (MODEL_CLASS *)self;
    int place = PlaceOf(class, name);
    if (place < 0 || !IsSame(class->Properties[place].Origin, class->Name)) return WBEM_E_NOT_FOUND_;
    memmove(&class->Properties[place], &class->Properties[place + 1], (size_t)(--class->PropertyCount - place) * sizeof(class->Properties[0]));
    return S_OK_;
}
static HRESULT ClassInheritsFrom(WBEM_OBJECT *self, LPCWSTR ancestor)
{
    Check(IsSame(ancestor, L"__Event"), "only the class of all events is asked about");
    return ((MODEL_CLASS *)self)->IsEvent ? S_OK_ : S_FALSE_;
}
static HRESULT ClassGetPropertyOrigin(WBEM_OBJECT *self, LPCWSTR name, BSTR *className)
{
    int place = PlaceOf((MODEL_CLASS *)self, name);
    if (place < 0) return WBEM_E_NOT_FOUND_;
    *className = SysAllocString(((MODEL_CLASS *)self)->Properties[place].Origin);
    return S_OK_;
}
static const WBEM_OBJECT_METHODS kClassMethods = {
    .AddRef = ClassAddRef, .Release = ClassRelease, .Clone = ClassClone, .Put = ClassPut, .Delete = ClassDelete,
    .InheritsFrom = ClassInheritsFrom, .GetPropertyOrigin = ClassGetPropertyOrigin
};

/*---------------------------------------------------------------------------
  exwbem_wider.c, exwmiclient.c, exwbem_select.c and excore.c.
---------------------------------------------------------------------------*/
BOOL ExwbemIsWide(WBEM_OBJECT *object, const ADDED_PROPERTY *added) { return PlaceOf((MODEL_CLASS *)object, added[0].Name) >= 0; }
WBEM_OBJECT *ExwbemMakeWiderClass(WBEM_OBJECT *object, const ADDED_PROPERTY *added, DWORD count) { (void)object; (void)added; (void)count; return NULL; }
WBEM_OBJECT *ExwbemMakeInstanceLike(WBEM_OBJECT *class, WBEM_OBJECT *object) { (void)class; (void)object; return NULL; }
DWORD ExWmiNumber(WBEM_OBJECT *object, LPCWSTR property, DWORD whenMissing) { (void)object; (void)property; return whenMissing; }
BSTR  ExWmiText(WBEM_OBJECT *object, LPCWSTR property)
{
    return SysAllocString(IsSame(property, L"__CLASS") ? ((MODEL_CLASS *)object)->Name : ((MODEL_CLASS *)object)->Above);
}
BOOL  ExwbemIsOfTheLibrary(const WBEM_OBJECT *object) { return !((const MODEL_CLASS *)object)->IsOfAnotherLibrary; }

static BOOL g_raises;                           /* the library runs out of memory */
ULONG ExCoreGuardedCall(EXCORE_GUARDED_ROUTINE routine, void *argument)
{
    routine(argument);
    return g_raises ? 0xE06D7363u : 0;          /* the exception of Visual C++ */
}

static MODEL_CLASS *g_movedUnder;
static BOOL         g_isInTheWay;
static long         g_moves;
static HRESULT THISCALL ModelUpdate(WBEM_OBJECT *above, WBEM_OBJECT *class, LONG flags, WBEM_OBJECT **updated)
{
    const MODEL_CLASS *old = (const MODEL_CLASS *)class, *parent = (const MODEL_CLASS *)above;
    MODEL_CLASS *made;
    int index;
    g_moves++;
    Check(flags == 0x20, "nothing may be lost: %d", (int)flags);
    Check(IsSame(parent->Name, old->Above), "under the class of the same name");
    if (g_isInTheWay) return IN_THE_WAY;
    if (g_raises) return S_OK_;
    made = MakeClass(old->Name, parent->Name, TRUE);
    for (index = 0; index < parent->PropertyCount; index++) WithProperty(made, parent->Properties[index].Name, parent->Properties[index].Origin);
    for (index = 0; index < old->PropertyCount; index++) if (IsSame(old->Properties[index].Origin, old->Name)) WithProperty(made, old->Properties[index].Name, old->Name);
    g_movedUnder = made;
    *updated = &made->Object;
    return S_OK_;
}
HMODULE GetModuleHandleW(LPCWSTR name)
{
    Check(IsSame(name, L"wbemcomn.dll"), "the library's name");
    return (HMODULE)0x6;
}
PVOID GetProcAddress(HMODULE module, LPCSTR name)
{
    Check(module == (HMODULE)0x6 && strcmp(name, "?Update@CWbemClass@@QAEJPAV1@JPAPAV1@@Z") == 0, "its method: %s", name);
    return (PVOID)ModelUpdate;
}

/*---------------------------------------------------------------------------
  The service: it knows one class, or none.
---------------------------------------------------------------------------*/
static MODEL_CLASS *g_known;
static long         g_asked;
static HRESULT ServiceGetObject(WBEM_SERVICES *self, BSTR path, LONG flags, PVOID context, PVOID *object, PVOID *callResult)
{
    (void)self; (void)flags; (void)context; (void)callResult;
    g_asked++;
    if (g_known == NULL || !IsSame(path, g_known->Name)) return WBEM_E_NOT_FOUND_;
    ClassAddRef(&g_known->Object);
    *object = g_known;
    return S_OK_;
}
static const WBEM_SERVICES_METHODS kServiceMethods = { .GetObject = ServiceGetObject };
static WBEM_SERVICES g_service = { &kServiceMethods };

/* What the service gets for `class`, and what has been asked and done for it. */
static WBEM_OBJECT *Stored(const char *check, MODEL_CLASS *class, MODEL_CLASS *known, long asked, long moves, BOOL isAnother)
{
    WBEM_OBJECT *stored = NULL;
    HRESULT result;
    int properties = class->PropertyCount;
    g_known = known;
    g_asked = g_moves = 0;
    result = ExwbemStoredClass(&g_service, &class->Object, &stored);
    Check((stored != NULL) == isAnother && result == (isAnother ? S_OK_ : S_FALSE_), "%s: another class: %d, %#x", check, stored != NULL, (unsigned)result);
    Check(g_asked == asked && g_moves == moves, "%s: asked %ld, moved %ld", check, g_asked, g_moves);
    Check(class->PropertyCount == properties && class->References == 1, "%s: the program's class is as it was", check);
    Check(known == NULL || known->References == 1, "%s: the service's class is given back", check);
    return stored;
}
static void Is(const char *check, WBEM_OBJECT *stored, LPCWSTR name, int properties)
{
    MODEL_CLASS *class = (MODEL_CLASS *)stored;
    if (class == NULL) return;
    Check(IsSame(class->Name, name) && class->PropertyCount == properties && PlaceOf(class, L"TIME_CREATED") < 0 && PlaceOf(class, L"SECURITY_DESCRIPTOR") < 0 &&
          PlaceOf(class, L"Number") >= 0, "%s: what it has: %d", check, class->PropertyCount);
    ClassRelease(stored);
}

int main(int count, char **words)
{
    MODEL_CLASS *all = MakeClass(L"__ExtrinsicEvent", L"__Event", TRUE), *wideAll = WithBoth(MakeClass(L"__ExtrinsicEvent", L"__Event", TRUE), L"__Event");
    MODEL_CLASS *plain = WithProperty(MakeClass(L"Happening", L"__ExtrinsicEvent", TRUE), L"Number", L"Happening");
    MODEL_CLASS *made = WithProperty(WithBoth(MakeClass(L"Happening", L"__ExtrinsicEvent", TRUE), L"__ExtrinsicEvent"), L"Number", L"Happening");
    MODEL_CLASS *changed = WithProperty(MakeClass(L"Happening", L"__ExtrinsicEvent", TRUE), L"Number", L"Happening");
    MODEL_CLASS *declared = WithBoth(WithProperty(MakeClass(L"Happening", L"__ExtrinsicEvent", TRUE), L"Number", L"Happening"), L"Happening");
    MODEL_CLASS *thing = WithBoth(MakeClass(L"Thing", NULL, FALSE), L"Thing");
    WBEM_OBJECT *stored = NULL;
    BOOL areItsOwn = FALSE;
    (void)words;
    if (count < 3) return 2;
    setvbuf(stdout, NULL, _IOLBF, 0);

    ExwbemCompleteEventClass(&changed->Object);
    Check(changed->PropertyCount == 3 && ExwbemIsWideEventClass(&changed->Object, &areItsOwn) && areItsOwn, "a class of events gets the two as its own");
    ExwbemCompleteEventClass(&changed->Object);
    Check(changed->PropertyCount == 3, "once");
    WithProperty(changed, L"More", L"Happening");
    Check(ExwbemIsWideEventClass(&made->Object, &areItsOwn) && !areItsOwn, "one that is made from such a class has them from there");
    Check(!ExwbemIsWideEventClass(&thing->Object, NULL) && !ExwbemIsWideEventClass(&plain->Object, NULL), "others have not");

    Stored("a program without a provider", made, all, 0, 0, FALSE);
    g_hasOwnProvider = TRUE;
    Check(ExwbemStoredClass(&g_service, NULL, &stored) == S_FALSE_ && stored == NULL, "no class at all");
    Stored("no class of events", thing, all, 0, 0, FALSE);
    Stored("without the two", plain, all, 0, 0, FALSE);
    Is("made from one of them", Stored("made from one of them", made, all, 1, 1, TRUE), L"Happening", 1);
    Stored("the service's has them", made, wideAll, 1, 0, FALSE);
    Stored("the service does not know the one above", made, NULL, 1, 0, FALSE);
    made->IsOfAnotherLibrary = TRUE;
    Stored("an object of another library's", made, all, 1, 0, FALSE);
    made->IsOfAnotherLibrary = FALSE;
    g_isInTheWay = TRUE;
    Stored("it does not fit", made, all, 1, 1, FALSE);
    g_isInTheWay = FALSE;
    g_raises = TRUE;
    Stored("the library has no memory", made, all, 1, 1, FALSE);
    g_raises = FALSE;
    Is("one of the service's, changed", Stored("one of the service's, changed", changed, plain, 1, 0, TRUE), L"Happening", 2);
    Stored("its author's own, new", declared, NULL, 1, 0, FALSE);
    Stored("its author's own, known", declared, declared, 1, 0, FALSE);
    g_cannotCopy = TRUE;
    Stored("no memory for a copy", changed, plain, 1, 0, FALSE);

    ClassRelease(&all->Object); ClassRelease(&wideAll->Object); ClassRelease(&plain->Object); ClassRelease(&made->Object);
    ClassRelease(&changed->Object); ClassRelease(&declared->Object); ClassRelease(&thing->Object);
    Check(g_blocks == 0, "everything is given back: %ld", g_blocks);
    printf("RESULT %ld %ld\n", g_checks, g_failures);
    return 0;
}
