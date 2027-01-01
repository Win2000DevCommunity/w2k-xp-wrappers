/*===========================================================================
  exwbem_eventclasses.c -- an event with the properties Windows XP's __Event has.

  Windows XP's class of all events has two properties that Windows 2000's has not:
  TIME_CREATED and SECURITY_DESCRIPTOR. An event gets the first in WMI's service
  (exwbem_eventtime.c) and the second where its provider is, when the provider has said who
  may get its events (modules/exwmiprv/exwmiprv_sinksecurity.c). For that it becomes an
  instance of a class that has them (exwbem_wider.c). The two come behind the others: what
  the service's own class says about the places of its properties is true for this one, too,
  so the event system can look at such an event as at any other.
  The classes that are made are kept, those used last first.
  A provider that knows Windows XP's class writes the descriptor into its events itself.
  The class it is given for that has the two as its own: Windows XP's providers inside WMI
  (modules/exwmiprv/exwmiprv_insidewmi.c), a program with a provider of its own
  (exwbem_namespace.c), and one that sends its events without COM (exwmiprv_pipes.c).
===========================================================================*/
#include "exwbem.h"
#include "exwmiclient.h"

__declspec(dllimport) void    WINAPI InitializeCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI EnterCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI LeaveCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI SysFreeString(BSTR text);

#define CIM_UINT64_                     21
#define CIM_LIST_OF_UINT8_              0x2011
#define CLASSES_KEPT_AT_MOST            64u

static const ADDED_PROPERTY kEventsProperties[] = {
    { L"TIME_CREATED", CIM_UINT64_, L"__Event" }, { L"SECURITY_DESCRIPTOR", CIM_LIST_OF_UINT8_, L"__Event" }
};
#define PROPERTY_COUNT (sizeof(kEventsProperties) / sizeof(kEventsProperties[0]))

/* A class of events with them. */
typedef struct _KEPT_CLASS {
    struct _KEPT_CLASS *Next;
    BSTR                Name, NamespaceName;
    DWORD               PropertyCount;                  /* of the service's */
    WBEM_OBJECT        *Class;
} KEPT_CLASS;

static DWORD       g_lock[6];                           /* CRITICAL_SECTION: the list */
static KEPT_CLASS *g_kept;

void ExwbemPrepareEventClasses(void) { InitializeCriticalSection(g_lock); }

static void ForgetClasses(KEPT_CLASS *kept)
{
    while (kept != NULL) {
        KEPT_CLASS *next = kept->Next;
        kept->Class->Methods->Release(kept->Class);
        SysFreeString(kept->Name);
        SysFreeString(kept->NamespaceName);
        ExwbemFree(kept);
        kept = next;
    }
}

static BOOL IsSameText(LPCWSTR one, LPCWSTR other) { return one == NULL || other == NULL ? one == other : ExWmiSameName(one, other); }

/* The kept class for events like this, now the first in the list, or NULL. One that has not
   fitted (`isOfNoUse`) is taken out and returned for the caller to forget. Under the lock. */
static KEPT_CLASS *FindKept(const KEPT_CLASS *wanted, BOOL isOfNoUse)
{
    KEPT_CLASS **place, *kept;
    for (place = &g_kept; *place != NULL; place = &(*place)->Next)
        if ((*place)->PropertyCount == wanted->PropertyCount && IsSameText((*place)->Name, wanted->Name) &&
            IsSameText((*place)->NamespaceName, wanted->NamespaceName)) break;
    kept = *place;
    if (kept == NULL) return NULL;
    *place = kept->Next;
    kept->Next = isOfNoUse ? NULL : g_kept;
    if (!isOfNoUse) g_kept = kept;
    return kept;
}

/* Takes the texts of `made` over. Too many: those not used for the longest time go. */
static void KeepClass(const KEPT_CLASS *made)
{
    KEPT_CLASS *kept = (KEPT_CLASS *)ExwbemAllocate(sizeof(*kept)), **place, *tooMany;
    DWORD count = 0;
    if (kept == NULL) {
        SysFreeString(made->Name);
        SysFreeString(made->NamespaceName);
        return;
    }
    *kept = *made;
    kept->Class->Methods->AddRef(kept->Class);
    EnterCriticalSection(g_lock);
    kept->Next = g_kept;
    g_kept = kept;
    for (place = &g_kept; *place != NULL && count < CLASSES_KEPT_AT_MOST; place = &(*place)->Next) count++;
    tooMany = *place;
    *place = NULL;
    LeaveCriticalSection(g_lock);
    ForgetClasses(tooMany);
}

/* The class for this event, with a reference. `isNew`: the one that is kept has not fitted. */
static WBEM_OBJECT *ClassFor(WBEM_OBJECT *event, BOOL isNew)
{
    KEPT_CLASS wanted = { NULL, ExWmiText(event, L"__CLASS"), ExWmiText(event, L"__NAMESPACE"), ExWmiNumber(event, L"__PROPERTY_COUNT", 0), NULL };
    KEPT_CLASS *kept;
    EnterCriticalSection(g_lock);
    kept = FindKept(&wanted, isNew);
    if (kept != NULL && !isNew) {
        wanted.Class = kept->Class;
        wanted.Class->Methods->AddRef(wanted.Class);
    }
    LeaveCriticalSection(g_lock);
    if (isNew) ForgetClasses(kept);
    if (wanted.Class == NULL) {
        wanted.Class = ExwbemMakeWiderClass(event, kEventsProperties, PROPERTY_COUNT);
        if (wanted.Class != NULL) {
            KeepClass(&wanted);
            return wanted.Class;
        }
    }
    SysFreeString(wanted.Name);
    SysFreeString(wanted.NamespaceName);
    return wanted.Class;
}

WBEM_OBJECT *ExwbemWiderEvent(WBEM_OBJECT *event)
{
    WBEM_OBJECT *wider = NULL;
    DWORD tries;
    if (ExwbemIsWide(event, kEventsProperties)) return EXWMI_SUCCEEDED(event->Methods->Clone(event, &wider)) ? wider : NULL;
    for (tries = 0; tries < 2 && wider == NULL; tries++) {                      /* its class may have been changed since */
        WBEM_OBJECT *class = ClassFor(event, tries != 0);
        if (class == NULL) return NULL;
        wider = ExwbemMakeInstanceLike(class, event);
        class->Methods->Release(class);
    }
    return wider;
}

void ExwbemCompleteEventClass(WBEM_OBJECT *class)
{
    DWORD index;
    if (class->Methods->InheritsFrom(class, L"__Event") != S_OK_ || ExwbemIsWide(class, kEventsProperties)) return;
    for (index = 0; index < PROPERTY_COUNT; index++)
        class->Methods->Put(class, kEventsProperties[index].Name, 0, NULL, kEventsProperties[index].Type);
}

BOOL ExwbemIsWideEventClass(WBEM_OBJECT *class, BOOL *areItsOwn)
{
    BSTR origin = NULL, name;
    if (class->Methods->InheritsFrom(class, L"__Event") != S_OK_ || !ExwbemIsWide(class, kEventsProperties)) return FALSE;
    if (areItsOwn != NULL) {
        if (EXWMI_FAILED(class->Methods->GetPropertyOrigin(class, kEventsProperties[0].Name, &origin))) origin = NULL;
        name = ExWmiText(class, L"__CLASS");
        *areItsOwn = origin != NULL && IsSameText(origin, name);
        SysFreeString(name);
        SysFreeString(origin);
    }
    return TRUE;
}

void ExwbemTakeFromEventClass(WBEM_OBJECT *class)
{
    DWORD index;
    for (index = 0; index < PROPERTY_COUNT; index++) class->Methods->Delete(class, kEventsProperties[index].Name);
}
