/*===========================================================================
  exwbem_eventtime_hostdriver.c -- the time ExWbem.dll gives WMI's events, on the build host:
  exwbem_eventtime_hosttest.py builds this 32-bit, with the address and undefined behaviour
  sanitizers, and talks to it.

  modules/exwbem/exwbem_eventtime.c and exwbem_eventclasses.c run here with models of an event
  and of exwbem_wider.c. An event is what its class, the version of that class and a number
  say; a class made for one version does not fit an event of another one.

  One command a line, its words divided by tabs. One line for an answer:
      EVENT event class namespace count version number    what the object says from now on
                                 (count: of its properties; version 0: it has a time of its
                                 own; version 9: the property for it, but no value): "ok"
      CLOCK time                 "ok"
      TIME filter event          the event is on its way to the filter: the number of the
                                 object that goes on (0: the event itself), its time and what
                                 it says
      WITHOUT-MEMORY number      request `number` for memory from now on fails: "ok"
      MADE                       how many classes have been made so far
      ALIVE                      how many objects and classes there are, and blocks of memory
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "exwbem_hostmodel.h"
#include "exwbem_eventsystem.h"
#include "exwmiclient.h"

typedef struct {
    const WBEM_OBJECT_METHODS *Methods;
    LONG  References;
    BOOL  IsClass;
    WCHAR ClassName[20], Namespace[20];
    DWORD PropertyCount, Version, Number, Serial;
    char  Time[24];
} THING;

#define EVENTS                  20
#define WITH_A_TIME             0               /* versions */
#define WITH_ROOM_FOR_ONE       9
static THING     g_events[EVENTS];
static long      g_locks, g_made, g_alive;
static DWORD     g_serials;
static ULONGLONG g_time;

void InitializeCriticalSection(PVOID section) { memset(section, 0, 24); }
void EnterCriticalSection(PVOID section) { (void)section; if (++g_locks > 1) abort(); }
void LeaveCriticalSection(PVOID section) { (void)section; if (--g_locks < 0) abort(); }
void GetSystemTimeAsFileTime(ULONGLONG *time) { *time = g_time; }

/*---------------------------------------------------------------------------
  Objects.
---------------------------------------------------------------------------*/
static ULONG ThingAddRef(WBEM_OBJECT *self) { if (((THING *)self)->References == 0) abort(); return (ULONG)++((THING *)self)->References; }
static ULONG ThingRelease(WBEM_OBJECT *self)
{
    THING *thing = (THING *)self;
    if (g_locks != 0 || thing->References == 0) abort();        /* the last reference may call anybody */
    if (--thing->References != 0) return (ULONG)thing->References;
    if (thing >= g_events && thing < g_events + EVENTS) abort();        /* the test has them all the time */
    g_alive--;
    GiveBlock(thing);
    return 0;
}
static HRESULT ThingClone(WBEM_OBJECT *self, WBEM_OBJECT **copy)
{
    THING *made = (THING *)TakeBlock(sizeof(*made));
    if (made == NULL) return WBEM_E_OUT_OF_MEMORY_;
    *made = *(THING *)self;
    made->References = 1;
    made->Serial = ++g_serials;
    g_alive++;
    *copy = (WBEM_OBJECT *)made;
    return S_OK_;
}
static BOOL IsSameClass(const THING *one, const THING *other)
{
    return ExWmiSameName(one->ClassName, other->ClassName) && ExWmiSameName(one->Namespace, other->Namespace) && one->Version == other->Version;
}
static HRESULT ThingCompareTo(WBEM_OBJECT *self, LONG flags, WBEM_OBJECT *other)
{
    if (g_locks != 0 || flags != 0) abort();
    return IsSameClass((THING *)self, (THING *)other) && ((THING *)self)->Number == ((THING *)other)->Number ? S_OK_ : (HRESULT)0x40001 /* WBEM_S_DIFFERENT */;
}
static const WBEM_OBJECT_METHODS kThingMethods = { .AddRef = ThingAddRef, .Release = ThingRelease, .Clone = ThingClone, .CompareTo = ThingCompareTo };

BSTR ExWmiText(WBEM_OBJECT *object, LPCWSTR property)
{
    const THING *thing = (const THING *)object;
    LPCWSTR text = ExWmiSameName(property, L"__CLASS") ? thing->ClassName : thing->Namespace;
    if (ExWmiSameName(property, L"TIME_CREATED")) text = thing->Version == WITH_A_TIME ? L"7" : L"";
    return *text != 0 ? SysAllocString(text) : NULL;
}
DWORD ExWmiNumber(WBEM_OBJECT *object, LPCWSTR property, DWORD whenMissing) { (void)property; (void)whenMissing; return ((THING *)object)->PropertyCount; }
HRESULT ExWmiPutText(WBEM_OBJECT *object, LPCWSTR property, LPCWSTR text)
{
    int index;
    if (!ExWmiSameName(property, L"TIME_CREATED") || lstrlenW(text) > 20) abort();
    for (index = 0; index <= lstrlenW(text); index++) ((THING *)object)->Time[index] = (char)text[index];
    return S_OK_;
}

/* exwbem_wider.c. */
static void CheckAdded(const ADDED_PROPERTY *added) { if (!ExWmiSameName(added[0].Name, L"TIME_CREATED") || added[0].Type != 21 || !ExWmiSameName(added[0].Origin, L"__Event")) abort(); }
BOOL ExwbemIsWide(WBEM_OBJECT *object, const ADDED_PROPERTY *added)
{
    CheckAdded(added);
    return ((THING *)object)->Version == WITH_A_TIME || ((THING *)object)->Version == WITH_ROOM_FOR_ONE;
}
WBEM_OBJECT *ExwbemMakeWiderClass(WBEM_OBJECT *object, const ADDED_PROPERTY *added, DWORD count)
{
    WBEM_OBJECT *made;
    CheckAdded(added);
    if (g_locks != 0 || ExwbemIsWide(object, added)) abort();
    if (count != 2 || EXWMI_FAILED(ThingClone(object, &made))) return NULL;
    ((THING *)made)->IsClass = TRUE;
    g_made++;
    return made;
}
WBEM_OBJECT *ExwbemMakeInstanceLike(WBEM_OBJECT *class, WBEM_OBJECT *object)
{
    WBEM_OBJECT *made;
    if (g_locks != 0 || !((THING *)class)->IsClass) abort();
    return IsSameClass((THING *)class, (THING *)object) && EXWMI_SUCCEEDED(ThingClone(object, &made)) ? made : NULL;
}

/*---------------------------------------------------------------------------
  The commands.
---------------------------------------------------------------------------*/
static void SetName(WCHAR *name, const char *text) { int index = 0; if (text[0] != '-') for (; text[index] != 0; index++) name[index] = (BYTE)text[index]; name[index] = 0; }

int main(void)
{
    static char line[1000];
    int index;
    setvbuf(stdout, NULL, _IOLBF, 0);
    ExwbemPrepareEventTime();
    ExwbemPrepareEventClasses();
    for (index = 0; index < EVENTS; index++) { g_events[index].Methods = &kThingMethods; g_events[index].References = 1; }
    while (fgets(line, sizeof(line), stdin) != NULL) {
        char *words[7] = { "", "", "", "", "", "", "" }, *word;
        int count = 0;
        line[strcspn(line, "\n")] = 0;
        for (word = strtok(line, "\t"); word != NULL && count < 7; word = strtok(NULL, "\t")) words[count++] = word;
        if (strcmp(words[0], "EVENT") == 0) {
            THING *event = &g_events[atoi(words[1])];
            SetName(event->ClassName, words[2]);
            SetName(event->Namespace, words[3]);
            event->PropertyCount = (DWORD)atoi(words[4]);
            event->Version = (DWORD)atoi(words[5]);
            event->Number = (DWORD)atoi(words[6]);
            puts("ok");
        } else if (strcmp(words[0], "CLOCK") == 0) {
            g_time = strtoull(words[1], NULL, 10);
            puts("ok");
        } else if (strcmp(words[0], "TIME") == 0) {
            WBEM_OBJECT *event = (WBEM_OBJECT *)&g_events[atoi(words[2])], *timed = ExwbemTimeEvent((PVOID)(ULONG_PTR)(0x1000 + atoi(words[1])), event);
            const THING *thing = (const THING *)timed;
            printf("%u\t%s\t%u\n", (unsigned)thing->Serial, thing->Time[0] != 0 ? thing->Time : "-", (unsigned)thing->Number);
            timed->Methods->Release(timed);
        } else if (strcmp(words[0], "WITHOUT-MEMORY") == 0) { g_failAt = atoi(words[1]); puts("ok"); }
        else if (strcmp(words[0], "MADE") == 0) printf("%ld\n", g_made);
        else if (strcmp(words[0], "ALIVE") == 0) { g_failAt = 0; printf("%ld\t%ld\n", g_alive, g_blocks); }
        else puts("?");
    }
    return 0;
}
