/*===========================================================================
  exwbem_eventtime.c -- in WMI's service: an event has the time it happened at (Windows XP's
                        __Event.TIME_CREATED).

  WHAT WINDOWS XP DOES (wbemess.dll and esscli.dll 5.1.2600.5512, read with their symbols:
  CTimeKeeper::DecorateObject)
  ----------------------------------------------------------------------------------------
  The class __Event, which every event is derived from, has two properties there that
  Windows 2000's has not:
      uint64 TIME_CREATED           when the event system has learned of the event: the
                                    system's time (UTC) in units of 100 ns since 1601. Of
                                    two events in one tick of the clock the second has a
                                    time greater by one, so times order events;
      uint8  SECURITY_DESCRIPTOR[]  who may get it. A provider can set it; without a value
                                    everybody may.
  Scripts read event.TIME_CREATED, and a log file's consumer writes "%TIME_CREATED%".

  HOW IT IS DONE HERE
  -------------------
  An event that has met a filter's query becomes one with the two properties before it goes
  to the filter's consumers (exwbem_wider.c). SECURITY_DESCRIPTOR has no value: Windows
  2000's service gives an event to everyone whose query it meets.
    - An event goes to one filter after the other. The last few are remembered, so all of
      them get the same object, with one time. A provider may use one object for one event
      after the other: a copy of the event tells whether it is still the same, and the
      first filter it went to whether it comes for the second time.
    - The classes that are made for that are kept, those used last first.
===========================================================================*/
#include "exwbem_eventsystem.h"
#include "exwmiclient.h"

__declspec(dllimport) void    WINAPI InitializeCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI EnterCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI LeaveCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI GetSystemTimeAsFileTime(ULONGLONG *time);
__declspec(dllimport) void    WINAPI SysFreeString(BSTR text);

#define CIM_UINT64_                     21
#define CIM_LIST_OF_UINT8_              0x2011
#define CLASSES_KEPT_AT_MOST            64u
#define EVENTS_REMEMBERED               8u              /* they come from several providers at the same time */
#define WBEM_S_SAME_                    ((HRESULT)0)

static const ADDED_PROPERTY kEventsProperties[] = {
    { L"TIME_CREATED", CIM_UINT64_, L"__Event" }, { L"SECURITY_DESCRIPTOR", CIM_LIST_OF_UINT8_, L"__Event" }
};

/* A class of events with them. */
typedef struct _KEPT_CLASS {
    struct _KEPT_CLASS *Next;
    BSTR                Name, NamespaceName;
    DWORD               PropertyCount;                  /* of the service's */
    WBEM_OBJECT        *Class;
} KEPT_CLASS;

/* An event that has been given its time; the three objects are held, or NULL. */
typedef struct {
    WBEM_OBJECT *Event, *Copy, *Timed;
    PVOID        FirstFilter;                           /* not held: an address to compare with */
} RECENT_EVENT;

static DWORD        g_lock[6];                          /* CRITICAL_SECTION: everything below */
static KEPT_CLASS  *g_kept;
static RECENT_EVENT g_recent[EVENTS_REMEMBERED];
static DWORD        g_nextRecent;                       /* the one that has been there for the longest time */
static ULONGLONG    g_clock, g_lastTime;                /* what the clock has said last, and the last event's time */

void ExwbemPrepareEventTime(void) { InitializeCriticalSection(g_lock); }

/*---------------------------------------------------------------------------
  The classes.
---------------------------------------------------------------------------*/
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
        wanted.Class = ExwbemMakeWiderClass(event, kEventsProperties, sizeof(kEventsProperties) / sizeof(kEventsProperties[0]));
        if (wanted.Class != NULL) {
            KeepClass(&wanted);
            return wanted.Class;
        }
    }
    SysFreeString(wanted.Name);
    SysFreeString(wanted.NamespaceName);
    return wanted.Class;
}

/*---------------------------------------------------------------------------
  The time.
---------------------------------------------------------------------------*/

/* WMI has a uint64 as a text with its digits. */
static void PutTime(WBEM_OBJECT *event, ULONGLONG time)
{
    WCHAR digits[21];                                   /* 2^64 has 20 */
    DWORD at = 20, part;
    digits[20] = 0;
    do {
        DWORD rest = 0;                                 /* divided by ten in parts of 16 bits, for 32-bit registers */
        ULONGLONG quotient = 0;
        for (part = 0; part < 4; part++) {
            DWORD number = rest << 16 | (DWORD)(time >> (48 - 16 * part) & 0xFFFF);
            quotient = quotient << 16 | number / 10;
            rest = number % 10;
        }
        digits[--at] = (WCHAR)('0' + rest);
        time = quotient;
    } while (time != 0);
    ExWmiPutText(event, kEventsProperties[0].Name, digits + at);
}

static WBEM_OBJECT *MakeTimed(WBEM_OBJECT *event)
{
    WBEM_OBJECT *timed = NULL, *class;
    ULONGLONG now, time;
    DWORD tries;
    if (ExwbemIsWide(event, kEventsProperties)) return NULL;
    for (tries = 0; tries < 2 && timed == NULL; tries++) {                      /* its class may have been changed since */
        class = ClassFor(event, tries != 0);
        if (class == NULL) return NULL;
        timed = ExwbemMakeInstanceLike(class, event);
        class->Methods->Release(class);
    }
    if (timed == NULL) return NULL;
    GetSystemTimeAsFileTime(&now);
    EnterCriticalSection(g_lock);
    time = now >= g_clock && now <= g_lastTime ? g_lastTime + 1 : now;          /* unless somebody has set the clock back */
    g_clock = now;
    g_lastTime = time;
    LeaveCriticalSection(g_lock);
    PutTime(timed, time);
    return timed;
}

static void Release(WBEM_OBJECT *object) { if (object != NULL) object->Methods->Release(object); }

/* The same event for another filter: the object made for the first one, with a reference. */
static WBEM_OBJECT *FindTimed(PVOID filter, WBEM_OBJECT *event)
{
    RECENT_EVENT found = { NULL, NULL, NULL, NULL };
    DWORD index;
    BOOL isSame;
    EnterCriticalSection(g_lock);
    for (index = 0; index < EVENTS_REMEMBERED && !(g_recent[index].Event == event && g_recent[index].FirstFilter != filter); index++) { }
    if (index < EVENTS_REMEMBERED) {
        found = g_recent[index];
        found.Copy->Methods->AddRef(found.Copy);
        found.Timed->Methods->AddRef(found.Timed);
    }
    LeaveCriticalSection(g_lock);
    if (found.Timed == NULL) return NULL;
    isSame = found.Copy->Methods->CompareTo(found.Copy, 0, event) == WBEM_S_SAME_;
    Release(found.Copy);
    if (isSame) return found.Timed;
    Release(found.Timed);
    return NULL;
}

/* In the place of an older one: of the same object's last event, when there is one. */
static void Remember(PVOID filter, WBEM_OBJECT *event, WBEM_OBJECT *timed)
{
    RECENT_EVENT made = { event, NULL, timed, filter }, old;
    DWORD index;
    if (EXWMI_FAILED(event->Methods->Clone(event, &made.Copy))) return;
    event->Methods->AddRef(event);
    timed->Methods->AddRef(timed);
    EnterCriticalSection(g_lock);
    for (index = 0; index < EVENTS_REMEMBERED && g_recent[index].Event != event; index++) { }
    if (index == EVENTS_REMEMBERED) {
        index = g_nextRecent;
        g_nextRecent = (g_nextRecent + 1) % EVENTS_REMEMBERED;
    }
    old = g_recent[index];
    g_recent[index] = made;
    LeaveCriticalSection(g_lock);
    Release(old.Event);
    Release(old.Copy);
    Release(old.Timed);
}

WBEM_OBJECT *ExwbemTimeEvent(PVOID filter, WBEM_OBJECT *event)
{
    WBEM_OBJECT *timed = FindTimed(filter, event);
    if (timed != NULL) return timed;
    timed = MakeTimed(event);
    if (timed != NULL) Remember(filter, event, timed);
    else {
        event->Methods->AddRef(event);
        timed = event;
    }
    return timed;
}
