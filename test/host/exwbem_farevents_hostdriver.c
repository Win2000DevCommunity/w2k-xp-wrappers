/*===========================================================================
  exwbem_farevents_hostdriver.c -- filters for the events of another namespace as ExWbem.dll
  looks after them inside WMI's service, on the build host: exwbem_farevents_hosttest.py
  builds this 32-bit, with the address and undefined behaviour sanitizers, and talks to it.

  modules/exwbem/exwbem_farevents.c is part of this file, so its thread's work can be done
  step by step. Around it are models of the event system's filters, of the clock and of the
  other namespaces, which can be missing, refuse a query or who asks it, end the listening and
  end with the service.

  One command a line, its words divided by tabs; names are a letter, queries a word ("bad" is
  refused, "kept" is kept from whoever asks). One line for an answer:
      LISTEN filter name query maker    the filter is switched on: "0", "1" (an ordinary query,
                                 for the name "-"), or "memory". "w+one": the query "one" of a
                                 filter that takes the events of "w" only (EventAccess). The
                                 maker is a digit, or "-": nobody knows him
      FORGET filter              it is switched off, or the event system lets it go: "ok"
      THREAD                     the thread's work: how many milliseconds it will wait for
                                 ("never")
      WAIT milliseconds          so much time goes by: whether the thread was to do something
                                 ("1") before the end of its wait
      NAMESPACE name exists      0 or 1: "ok"; one that goes ends the listening there
      EVENT name query number    something happens there: the filters that are told, in the
                                 order of their numbers, each with whose events it has said
                                 there that it takes, and who has made it, or "none"
      END                        the service ends: from now on its core refuses everything
      CALLS                      how many calls there have been since the last time
      LISTENERS                  how many there are in all namespaces
      WITHOUT-MEMORY number      request `number` for memory from now on fails: "ok"
      BLOCKS                     how many blocks of memory have not been given back
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "exwbem_hostmodel.h"
#include "../../modules/exwbem/exwbem_farevents.c"

/*---------------------------------------------------------------------------
  Windows.
---------------------------------------------------------------------------*/
const EXWMI_GUID kIidUnknown = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static DWORD g_now = 0xFFFFF000u;               /* the clock runs over soon */
static BOOL  g_isSet;                           /* the thread's event */
static long  g_locks, g_calls;

void InitializeCriticalSection(PVOID section) { memset(section, 0, 24); }
void EnterCriticalSection(PVOID section) { (void)section; if (++g_locks > 1) abort(); }
void LeaveCriticalSection(PVOID section) { (void)section; if (--g_locks < 0) abort(); }
HANDLE CreateEventW(PVOID security, BOOL isManual, BOOL isSet, LPCWSTR name) { (void)security; (void)name; if (isManual) abort(); g_isSet = isSet; return (HANDLE)0xE; }
BOOL   SetEvent(HANDLE event) { if (event != (HANDLE)0xE) abort(); g_isSet = TRUE; return TRUE; }
DWORD  WaitForSingleObject(HANDLE object, DWORD milliseconds) { (void)object; (void)milliseconds; abort(); }
HANDLE CreateThread(PVOID security, SIZE_T stackBytes, THREAD_ROUTINE routine, PVOID parameter, DWORD flags, PDWORD threadId)
{ (void)security; (void)stackBytes; (void)flags; if (routine != FarThread || parameter != NULL) abort(); *threadId = 1; return (HANDLE)0x7; }
BOOL   CloseHandle(HANDLE handle) { return handle != NULL; }
DWORD  GetTickCount(void) { return g_now; }
HRESULT CoInitializeEx(PVOID reserved, DWORD apartment) { (void)reserved; (void)apartment; return S_OK_; }

/* A SID is a digit here, and its text "S-1-3". */
BOOL ConvertSidToStringSidW(PVOID sid, LPWSTR *text)
{
    static const WCHAR kText[] = { 'S', '-', '1', '-', 0, 0 };
    *text = (LPWSTR)TakeBlock(sizeof(kText));
    if (*text == NULL) return FALSE;
    memcpy(*text, kText, sizeof(kText));
    (*text)[4] = *(const BYTE *)sid;
    return TRUE;
}
HANDLE LocalFree(HANDLE memory) { GiveBlock(memory); return NULL; }

static void NoLockMayBeHeld(void) { if (g_locks != 0) abort(); g_calls++; }     /* a call into WMI */

/*---------------------------------------------------------------------------
  The filters: by their numbers.
---------------------------------------------------------------------------*/
#define FILTERS_AT_MOST         100
typedef struct { BOOL IsAlive; LONG Held; } FILTER;
static FILTER g_filters[FILTERS_AT_MOST];
static char   g_told[FILTERS_AT_MOST + 1];
static WCHAR  g_access, g_accessTold[FILTERS_AT_MOST + 1];     /* whose events the listener takes, as it has said there, ... */
static WCHAR  g_maker, g_makerTold[FILTERS_AT_MOST + 1];       /* ... and who has made its filter; '-': nobody knows */
static LONG   g_event;

BOOL ExwbemHoldFilter(PVOID filter)
{
    if (g_locks != 1) abort();                  /* only so the filter cannot go meanwhile */
    ((FILTER *)filter)->Held++;
    return ((FILTER *)filter)->IsAlive;
}
void ExwbemLetFilterGo(PVOID filter) { NoLockMayBeHeld(); if (--((FILTER *)filter)->Held < 0) abort(); }
HRESULT ExwbemGiveToFilter(PVOID filter, LONG count, WBEM_OBJECT **events)
{
    NoLockMayBeHeld();
    if (!((FILTER *)filter)->IsAlive || count != 1 || (LONG)(LONG_PTR)events[0] != g_event) abort();
    g_told[(FILTER *)filter - g_filters]++;
    g_accessTold[(FILTER *)filter - g_filters] = g_access;
    g_makerTold[(FILTER *)filter - g_filters] = g_maker;
    return S_OK_;
}

/*---------------------------------------------------------------------------
  The namespaces, and who listens there.
---------------------------------------------------------------------------*/
#define LISTENERS_AT_MOST       400
typedef struct { const WBEM_SERVICES_METHODS *Methods; LONG References; WCHAR Name; } NAMESPACE;
typedef struct { WCHAR Name, Query, Access, Maker; WBEM_OBJECT_SINK *Sink; } LISTENER;
static BOOL     g_exists[128], g_isEnding;
static LISTENER g_listeners[LISTENERS_AT_MOST];
static long     g_connections;

static void EndListening(LISTENER *listener, HRESULT status)
{
    WBEM_OBJECT_SINK *sink = listener->Sink;
    listener->Sink = NULL;
    sink->Methods->SetStatus(sink, 0, status, NULL, NULL);
    sink->Methods->Release(sink);
}

static ULONG NamespaceRelease(WBEM_SERVICES *self)
{
    NoLockMayBeHeld();
    if (g_isEnding) abort();                    /* not even that */
    if (--((NAMESPACE *)self)->References == 0) { g_connections--; free(self); return 0; }
    return 1;
}
static HRESULT NamespaceListen(WBEM_SERVICES *self, BSTR language, BSTR query, LONG flags, PVOID context, PVOID sink)
{
    DWORD place, begin = 0, length, rest = 0, maker, part;
    (void)context;
    NoLockMayBeHeld();
    if (flags != 0 || lstrlenW(language) != 3) abort();
    if (g_isEnding) return CO_E_SERVER_STOPPING_;
    if (!g_exists[((NAMESPACE *)self)->Name]) return WBEM_E_INVALID_NAMESPACE_;
    if (ExwbemSplitAccess(query, &begin, &length, &rest) && length != 1) abort();
    place = rest;
    if (!ExwbemSplitMaker(query + rest, &maker, &length, &part) || (length != 0 && length != 5)) abort();
    maker = length != 0 ? query[rest + maker + 4] : '-';
    rest += part;
    if (query[rest] == 'b') return WBEM_E_INVALID_QUERY_;
    if (query[rest] == 'k') {                   /* the provider refuses him: that comes when he listens already */
        ((WBEM_OBJECT_SINK *)sink)->Methods->SetStatus((WBEM_OBJECT_SINK *)sink, 0, WBEM_E_ACCESS_DENIED_, NULL, NULL);
        return S_OK_;
    }
    begin = place != 0 ? query[begin] : 0;
    for (place = 0; g_listeners[place].Sink != NULL; place++) if (place + 1 == LISTENERS_AT_MOST) abort();
    g_listeners[place].Name = ((NAMESPACE *)self)->Name;
    g_listeners[place].Query = query[rest];
    g_listeners[place].Access = (WCHAR)begin;
    g_listeners[place].Maker = (WCHAR)maker;
    g_listeners[place].Sink = (WBEM_OBJECT_SINK *)sink;
    g_listeners[place].Sink->Methods->AddRef(g_listeners[place].Sink);
    return S_OK_;
}
static HRESULT NamespaceCancel(WBEM_SERVICES *self, PVOID sink)
{
    DWORD place;
    (void)self;
    NoLockMayBeHeld();
    if (g_isEnding) return CO_E_SERVER_STOPPING_;
    for (place = 0; place < LISTENERS_AT_MOST; place++) if (g_listeners[place].Sink == sink) { EndListening(&g_listeners[place], (HRESULT)0x80041032L); return S_OK_; }
    return WBEM_E_NOT_FOUND_;                   /* it has ended by itself */
}
static const WBEM_SERVICES_METHODS kNamespaceMethods = { .Release = NamespaceRelease, .ExecNotificationQueryAsync = NamespaceListen, .CancelAsyncCall = NamespaceCancel };

HRESULT ExWmiConnectInside(LPCWSTR namespacePath, WBEM_SERVICES **services)
{
    NAMESPACE *made;
    NoLockMayBeHeld();
    if (g_isEnding) abort();
    if (lstrlenW(namespacePath) != 1) abort();
    if (!g_exists[namespacePath[0]]) return WBEM_E_INVALID_NAMESPACE_;
    made = (NAMESPACE *)calloc(1, sizeof(*made));
    made->Methods = &kNamespaceMethods;
    made->References = 1;
    made->Name = namespacePath[0];
    g_connections++;
    *services = (WBEM_SERVICES *)made;
    return S_OK_;
}
BSTR ExWmiNamespaceOf(LPCWSTR path) { return SysAllocString(path[0] == '\\' ? path + 4 : path); }       /* "\\.\a" */

static LONG CountListeners(void)
{
    LONG count = 0;
    DWORD place;
    for (place = 0; place < LISTENERS_AT_MOST; place++) count += g_listeners[place].Sink != NULL;
    return count;
}

/*---------------------------------------------------------------------------
  The commands.
---------------------------------------------------------------------------*/
static void Listen(FILTER *filter, const char *name, const char *query, const char *maker)
{
    static WCHAR text[200];
    BYTE sid = (BYTE)maker[0];
    char line[200], access[40] = "";
    HRESULT result;
    int index;
    if (query[1] == '+') {
        sprintf(access, "[EventAccess=\"%c\"] ", query[0]);
        query += 2;
    }
    if (name[0] == '-') snprintf(line, sizeof(line), "%s%s", access, query);
    else snprintf(line, sizeof(line), "%s[EventNamespace=\"%s%s\"] %s", access, name[1] == '.' ? "\\\\.\\" : "", (char[2]){ name[0], 0 }, query);
    for (index = 0; index <= (int)strlen(line); index++) text[index] = (BYTE)line[index];
    filter->IsAlive = TRUE;
    result = ExwbemListenFar(filter, text, sid >= '0' && sid <= '9' ? &sid : NULL);
    if (result == WBEM_E_OUT_OF_MEMORY_) puts("memory"); else printf("%d\n", (int)result);
}

static void Tell(WCHAR name, WCHAR query, LONG number)
{
    DWORD place;
    BOOL isAnyone = FALSE;
    memset(g_told, 0, sizeof(g_told));
    g_event = number;
    for (place = 0; place < LISTENERS_AT_MOST; place++) {
        WBEM_OBJECT *event = (WBEM_OBJECT *)(LONG_PTR)number;
        LISTENER *listener = &g_listeners[place];
        g_access = listener->Access;
        g_maker = listener->Maker;
        if (listener->Sink != NULL && listener->Name == name && listener->Query == query) listener->Sink->Methods->Indicate(listener->Sink, 1, &event);
    }
    for (place = 0; place < FILTERS_AT_MOST; place++) {
        if (g_told[place] == 0) continue;
        printf("%s%u%s%c%s", isAnyone ? "," : "", (unsigned)place, (char[2]){ (char)g_accessTold[place], 0 }, (char)g_makerTold[place], g_told[place] > 1 ? "!" : "");
        isAnyone = TRUE;
    }
    puts(isAnyone ? "" : "none");
}

int main(void)
{
    static char line[1000];
    DWORD until = 0, pause = 0xFFFFFFFFu, place;
    setvbuf(stdout, NULL, _IOLBF, 0);
    ExwbemPrepareFarEvents();
    while (fgets(line, sizeof(line), stdin) != NULL) {
        char *words[5] = { "", "", "", "", "" }, *word;
        int count = 0;
        FILTER *filter;
        line[strcspn(line, "\n")] = 0;
        for (word = strtok(line, "\t"); word != NULL && count < 5; word = strtok(NULL, "\t")) words[count++] = word;
        filter = &g_filters[atoi(words[1]) % FILTERS_AT_MOST];
        if (strcmp(words[0], "LISTEN") == 0) Listen(filter, words[2], words[3], words[4]);
        else if (strcmp(words[0], "FORGET") == 0) {
            ExwbemForgetFarFilter(filter);
            filter->IsAlive = FALSE;
            puts("ok");
        } else if (strcmp(words[0], "THREAD") == 0) {
            g_isSet = FALSE;
            pause = LookAfterFilters();
            until = g_now + pause;
            if (pause == 0xFFFFFFFFu) puts("never"); else printf("%u\n", (unsigned)pause);
        } else if (strcmp(words[0], "WAIT") == 0) {
            DWORD milliseconds = (DWORD)atoi(words[1]);
            printf("%d\n", g_isSet || (pause != 0xFFFFFFFFu && (LONG)(until - g_now) <= (LONG)milliseconds));
            g_now += milliseconds;
        } else if (strcmp(words[0], "NAMESPACE") == 0) {
            g_exists[(int)words[1][0]] = words[2][0] == '1';
            for (place = 0; place < LISTENERS_AT_MOST; place++)
                if (words[2][0] == '0' && g_listeners[place].Sink != NULL && g_listeners[place].Name == (BYTE)words[1][0]) EndListening(&g_listeners[place], (HRESULT)0x8004100EL);
            puts("ok");
        } else if (strcmp(words[0], "EVENT") == 0) Tell((BYTE)words[1][0], (BYTE)words[2][0], atoi(words[3]));
        else if (strcmp(words[0], "END") == 0) { g_isEnding = TRUE; puts("ok"); }
        else if (strcmp(words[0], "CALLS") == 0) { printf("%ld\n", g_calls); g_calls = 0; }
        else if (strcmp(words[0], "LISTENERS") == 0) printf("%d\t%ld\n", (int)CountListeners(), g_connections);
        else if (strcmp(words[0], "WITHOUT-MEMORY") == 0) { g_failAt = atoi(words[1]); puts("ok"); }
        else if (strcmp(words[0], "BLOCKS") == 0) { g_failAt = 0; printf("%ld\n", g_blocks); }
        else puts("?");
    }
    return 0;
}
