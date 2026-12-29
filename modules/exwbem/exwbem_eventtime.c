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
  to the filter's consumers (exwbem_eventclasses.c). SECURITY_DESCRIPTOR has the value its
  provider has given it, in an event that has the property already (exwbem_eventaccess.c), or
  none. An event goes to one filter after the other. The last few are remembered, so all of
  them get the same object, with one time. A provider may use one object for one event after
  the other: a copy of the event tells whether it is still the same, and the first filter it
  went to whether it comes for the second time.
===========================================================================*/
#include "exwbem_eventsystem.h"
#include "exwmiclient.h"

__declspec(dllimport) void    WINAPI InitializeCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI EnterCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI LeaveCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI GetSystemTimeAsFileTime(ULONGLONG *time);
__declspec(dllimport) void    WINAPI SysFreeString(BSTR text);

#define EVENTS_REMEMBERED               8u              /* they come from several providers at the same time */
#define WBEM_S_SAME_                    ((HRESULT)0)

/* An event that has been given its time; the three objects are held, or NULL. */
typedef struct {
    WBEM_OBJECT *Event, *Copy, *Timed;
    PVOID        FirstFilter;                           /* not held: an address to compare with */
} RECENT_EVENT;

static DWORD        g_lock[6];                          /* CRITICAL_SECTION: everything below */
static RECENT_EVENT g_recent[EVENTS_REMEMBERED];
static DWORD        g_nextRecent;                       /* the one that has been there for the longest time */
static ULONGLONG    g_clock, g_lastTime;                /* what the clock has said last, and the last event's time */

void ExwbemPrepareEventTime(void) { InitializeCriticalSection(g_lock); }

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
    ExWmiPutText(event, L"TIME_CREATED", digits + at);
}

/* An event can have the property already: with its time, when it comes from another namespace
   (exwbem_farevents.c), or without, from a provider that knows Windows XP's class. */
static WBEM_OBJECT *MakeTimed(WBEM_OBJECT *event)
{
    BSTR itsTime = ExWmiText(event, L"TIME_CREATED");
    WBEM_OBJECT *timed = itsTime == NULL ? ExwbemWiderEvent(event) : NULL;
    ULONGLONG now, time;
    SysFreeString(itsTime);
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
