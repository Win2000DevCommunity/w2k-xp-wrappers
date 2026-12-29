/*===========================================================================
  exwbem_eventsystem.c -- in between the filters of WMI's event system and their events,
                          inside the service: queries with Windows XP's LIKE, also those of
                          permanent subscriptions, of events that are counted and of
                          programs on other computers; filters for the events of another
                          namespace; events with their time; events not everybody may get.

  WHY
  ---
  A query with LIKE is taken care of in the program that asks it (exwbem_query.c). A
  permanent subscription is asked by nobody: its __EventFilter lies in WMI's database, and
  the event system of the service (wbemess.dll) goes by the query in it. Windows 2000's
  refuses one with LIKE. The same is true of "GROUP WITHIN": there the event system counts.
  Four things more that Windows XP's events and filters have can only be done here: an event's
  TIME_CREATED (exwbem_eventtime.c) and SECURITY_DESCRIPTOR, a filter's EventAccess
  (both exwbem_eventaccess.c) and its EventNamespace (exwbem_farevents.c).

  WHAT WINDOWS 2000 DOES (wbemess.dll 1.50.1085.100, read with its symbols)
  --------------------------------------------------------------------------
  Every query is an object of CPermanentFilter or CTempFilter, both made from
  CGenericFilter. Wherever its text is looked at, QL1_Parser of wbemcomn.dll takes it apart.
  Three of the object's virtual methods matter here:
      GetCoveringQuery   gives the query, as text and taken apart. With it the event system
                         tells the sources of events what is wanted, and looks at an event
                         itself where a source has not;
      NonFilterIndicate  gets the events that meet the query. From here they go to the
                         counting or to the consumers, with the properties asked for;
      GetCallContext     gives the call a program has asked the query with.

  HOW IT IS DONE HERE
  -------------------
  This module is registered for the class of the event system, as it is for WMI's locator
  (exwbem.c), and hands out the one of Windows 2000's wbemess.dll. Before the first time it
  puts itself in between, in memory:
    - The parser gets for a query with LIKE the one exwbem_query.c makes of it: every event
      that meets the query meets that one, and what Windows XP refuses is still refused.
      (wbemess.dll's imports of the parser, and of the conditions that are made from a text.)
    - GetCoveringQuery gives that text, and the query with LIKE is kept with the filter, as is
      whose events it takes. For the events of another namespace it gives one that no event
      meets.
    - NonFilterIndicate passes on the events that meet the query with LIKE, that come from
      somebody the filter takes events from, and that the one who asks may get; to a filter
      that asks for all properties ("SELECT *") events with their time.
  The methods are changed in the tables of the two classes. A table is recognised by what its
  methods call, by the names of wbemcomn.dll's functions; unless there are exactly two, nothing
  is changed, and LIKE stays unknown there.
===========================================================================*/
#include "exwbem_query.h"
#include "exwbem_eventsystem.h"
#include "exwbem_subscription.h"

__declspec(dllimport) void    WINAPI InitializeCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI EnterCriticalSection(PVOID section);
__declspec(dllimport) void    WINAPI LeaveCriticalSection(PVOID section);
__declspec(dllimport) BSTR    WINAPI SysAllocString(LPCWSTR text);
__declspec(dllimport) BSTR    WINAPI SysAllocStringLen(LPCWSTR text, UINT length);
__declspec(dllimport) void    WINAPI SysFreeString(BSTR text);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) PVOID   WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) INT     WINAPI lstrlenW(LPCWSTR text);
__declspec(dllimport) BOOL    WINAPI VirtualProtect(PVOID address, SIZE_T bytes, DWORD protection, PDWORD before);
__declspec(dllimport) LONG    WINAPI InterlockedExchange(LONG volatile *value, LONG newValue);
__declspec(dllimport) DWORD   WINAPI TlsAlloc(void);
__declspec(dllimport) BOOL    WINAPI TlsSetValue(DWORD slot, PVOID value);
__declspec(dllimport) PVOID   WINAPI TlsGetValue(DWORD slot);
__declspec(dllimport) HRESULT WINAPI VariantClear(WMI_VALUE *value);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) HANDLE  WINAPI LocalFree(HANDLE memory);

#define THISCALL                __attribute__((thiscall))       /* a C++ method: the object in ECX */
#define PARSERS_LIBRARY         "wbemcomn.dll"
#define NO_SLOT                 0xFFFFFFFFu                     /* TLS_OUT_OF_INDEXES */

/*---------------------------------------------------------------------------
  Queries for the event system.
---------------------------------------------------------------------------*/

/* A query no event meets: there is no namespace without a name. */
static const WCHAR kNoEvents[] = L"SELECT * FROM __NamespaceCreationEvent WHERE TargetNamespace.Name = \"\"";

/* What stands for a query with LIKE; S_FALSE_: there is none in it. */
static HRESULT QueryWithoutLike(LPCWSTR text, LIKE_QUERY **query, BSTR *forTheService)
{
    return ReadLikeQuery(L"WQL", text, QUERY_OF_THE_EVENT_SYSTEM, query, forTheService);
}

/* The memory of wbemess.dll's and wbemcomn.dll's operator new, and the destructor of a query
   that has been taken apart. */
static PVOID (__cdecl  *g_allocate)(DWORD bytes);
static BOOL  (__cdecl  *g_free)(PVOID memory);
static void  (THISCALL *g_endExpression)(PVOID expression);

/* wbemcomn.dll's CGenLexSource: what QL1_Parser reads its text from. */
typedef struct _TEXT_SOURCE TEXT_SOURCE;
typedef struct {
    WCHAR (THISCALL *NextCharacter)(TEXT_SOURCE *self);         /* 0 at the end */
    void  (THISCALL *PushBack)(TEXT_SOURCE *self, WCHAR character);
    void  (THISCALL *Reset)(TEXT_SOURCE *self);
} TEXT_SOURCE_METHODS;
struct _TEXT_SOURCE { const TEXT_SOURCE_METHODS *Methods; };

/* One with the query without LIKE; it is there as long as the parser. */
typedef struct _CHANGED_SOURCE {
    TEXT_SOURCE             Source;
    LPCWSTR                 At;
    BSTR                    Text;
    PVOID                   Parser;
    struct _CHANGED_SOURCE *Next;
} CHANGED_SOURCE;

/* What is known of a filter that has been switched on. */
typedef struct _FILTER_NOTE {
    PVOID                Filter;
    LIKE_QUERY          *Query;                                 /* NULL: one without LIKE */
    BOOL                 WantsAll;                              /* "SELECT *": the others' properties are taken out
                                                                   by their places in the class behind this module */
    PVOID                Access;                                /* whose events it takes; NULL: everybody's */
    HANDLE               Identity;                              /* who asks; NULL as long as it did not matter */
    struct _FILTER_NOTE *Next;
} FILTER_NOTE;

static DWORD           g_lock[6];                               /* CRITICAL_SECTION: the two lists */
static CHANGED_SOURCE *g_sources;
static FILTER_NOTE    *g_filters;
static DWORD           g_switchingOnSlot = NO_SLOT;             /* a thread's: not NULL while it is in GetCoveringQuery */

/*---------------------------------------------------------------------------
  The parser.
---------------------------------------------------------------------------*/
static PVOID (THISCALL *g_makeParser)(PVOID parser, TEXT_SOURCE *source);
static void  (THISCALL *g_endParser)(PVOID parser);

/* The same as wbemcomn.dll's CTextLexSource. */
static WCHAR THISCALL SourceNextCharacter(TEXT_SOURCE *self) { return *((CHANGED_SOURCE *)self)->At++; }
static void  THISCALL SourcePushBack(TEXT_SOURCE *self, WCHAR character) { (void)character; ((CHANGED_SOURCE *)self)->At--; }
static void  THISCALL SourceReset(TEXT_SOURCE *self) { ((CHANGED_SOURCE *)self)->At = ((CHANGED_SOURCE *)self)->Text; }
static const TEXT_SOURCE_METHODS kSourceMethods = { SourceNextCharacter, SourcePushBack, SourceReset };

/* The whole text, the caller's to free; NULL without memory. */
static WCHAR *TextOfSource(TEXT_SOURCE *source)
{
    DWORD count = 0, index;
    WCHAR *text;
    while (source->Methods->NextCharacter(source) != 0) count++;
    source->Methods->Reset(source);
    text = (WCHAR *)ExwbemAllocate((count + 1) * sizeof(WCHAR));
    for (index = 0; index < count && text != NULL; index++) text[index] = source->Methods->NextCharacter(source);
    source->Methods->Reset(source);
    if (text != NULL) text[count] = 0;
    return text;
}

static void ForgetSource(PVOID parser)
{
    CHANGED_SOURCE **place, *source;
    EnterCriticalSection(g_lock);
    for (place = &g_sources; *place != NULL && (*place)->Parser != parser; place = &(*place)->Next) { }
    source = *place;
    if (source != NULL) *place = source->Next;
    LeaveCriticalSection(g_lock);
    if (source == NULL) return;
    SysFreeString(source->Text);
    ExwbemFree(source);
}

/* Whose events a filter with this text takes, for the caller to free with LocalFree; NULL: it
   does not say it. `rest`: where the text goes on behind that. S_FALSE_: what it says is no
   security descriptor, and the filter takes nobody's. */
static HRESULT TakeAccess(LPCWSTR text, DWORD *rest, PVOID *access)
{
    DWORD begin, length;
    BSTR written;
    HRESULT result;
    *rest = 0;
    *access = NULL;
    if (!ExwbemSplitAccess(text, &begin, &length, rest) || length == 0) return S_OK_;
    written = SysAllocStringLen(text + begin, length);
    if (written == NULL) return WBEM_E_OUT_OF_MEMORY_;
    result = ExwbemReadAccess(written, access);
    SysFreeString(written);
    return result;
}

/* What the service is to read for a filter's or a program's text, the caller's to free;
   S_FALSE_: the text as it is. A filter is looked at with its real query when it is written.
   When it is switched on, one that waits for the events of another namespace, or takes
   nobody's, has a query no event meets. */
static HRESULT TextForTheService(LPCWSTR text, BSTR *forTheService)
{
    DWORD begin, length, rest, queryBegin = 0;
    PVOID access;
    LIKE_QUERY *query;
    BOOL isFar;
    HRESULT result = TakeAccess(text, &rest, &access);
    if (EXWMI_FAILED(result)) return result;
    if (access != NULL) LocalFree(access);
    isFar = ExwbemSplitFarQuery(text + rest, &begin, &length, &queryBegin);
    if (isFar) rest += queryBegin;
    text = (isFar || result == S_FALSE_) && TlsGetValue(g_switchingOnSlot) != NULL ? kNoEvents : text + rest;
    result = QueryWithoutLike(text, &query, forTheService);
    if (result == S_OK_) ReleaseLikeQuery(query);               /* the filter has its own (GetCoveringQuery) */
    if (result != S_FALSE_ || (rest == 0 && text != kNoEvents)) return result;
    *forTheService = SysAllocString(text);
    return *forTheService != NULL ? S_OK_ : WBEM_E_OUT_OF_MEMORY_;
}

/* What the parser is to read. Without memory it gets the query as it is, and refuses it. */
static TEXT_SOURCE *SourceFor(PVOID parser, TEXT_SOURCE *source)
{
    WCHAR *text = TextOfSource(source);
    CHANGED_SOURCE *changed;
    BSTR forTheService;
    HRESULT result;
    if (text == NULL) return source;
    result = TextForTheService(text, &forTheService);
    ExwbemFree(text);
    if (result != S_OK_) return source;
    changed = (CHANGED_SOURCE *)ExwbemAllocate(sizeof(*changed));
    if (changed == NULL) {
        SysFreeString(forTheService);
        return source;
    }
    changed->Source.Methods = &kSourceMethods;
    changed->At = changed->Text = forTheService;
    changed->Parser = parser;
    EnterCriticalSection(g_lock);
    changed->Next = g_sources;
    g_sources = changed;
    LeaveCriticalSection(g_lock);
    return &changed->Source;
}

static PVOID THISCALL MakeParser(PVOID parser, TEXT_SOURCE *source)
{
    return g_makeParser(parser, SourceFor(parser, source));
}

static void THISCALL EndParser(PVOID parser)
{
    g_endParser(parser);
    ForgetSource(parser);
}

/* CEvalTree::CreateFromQuery with a text takes it apart inside wbemcomn.dll: those a
   provider's registration has (EventQueryList). */
static HRESULT (THISCALL *g_makeTree)(PVOID tree, PVOID classes, LPCWSTR text);

static HRESULT THISCALL MakeTree(PVOID tree, PVOID classes, LPCWSTR text)
{
    LIKE_QUERY *query;
    BSTR forTheService;
    HRESULT result = text != NULL ? QueryWithoutLike(text, &query, &forTheService) : S_FALSE_;
    if (result != S_OK_) return EXWMI_FAILED(result) ? result : g_makeTree(tree, classes, text);
    ReleaseLikeQuery(query);
    result = g_makeTree(tree, classes, forTheService);
    SysFreeString(forTheService);
    return result;
}

/*---------------------------------------------------------------------------
  The filters.
---------------------------------------------------------------------------*/

/* The places of the methods in the table of a filter's class (CEventSink's part of it). */
enum { FILTER_ADD_REF = 1, FILTER_RELEASE = 2, FILTER_DESTRUCTOR = 5, FILTER_GET_COVERING_QUERY = 8, FILTER_GET_READY_TO_FILTER = 11,
       FILTER_GET_CALL_CONTEXT = 14, FILTER_NON_FILTER_INDICATE = 16, FILTER_METHODS };

typedef ULONG   (WINAPI   *COUNT_FILTER)(PVOID filter);
typedef PVOID   (THISCALL *END_FILTER)(PVOID filter, DWORD flags);
typedef HRESULT (THISCALL *GET_COVERING_QUERY)(PVOID filter, WCHAR **language, WCHAR **text, BOOL *isExact, PVOID *expression);
typedef HRESULT (WINAPI   *NON_FILTER_INDICATE)(PVOID filter, LONG count, WBEM_OBJECT **events);
typedef PVOID   (THISCALL *GET_CALL_CONTEXT)(PVOID filter);

/* The two classes, with the methods they had. */
typedef struct {
    PVOID              *Table;
    END_FILTER          End;
    GET_COVERING_QUERY  GetCoveringQuery;
    NON_FILTER_INDICATE NonFilterIndicate;
} FILTER_CLASS;
static FILTER_CLASS g_classes[2];

static const FILTER_CLASS *ClassOf(PVOID filter) { return &g_classes[*(PVOID **)filter == g_classes[1].Table]; }

/* Under the lock; NULL: it has not been switched on. */
static FILTER_NOTE *NoteOf(PVOID filter)
{
    FILTER_NOTE *note = g_filters;
    while (note != NULL && note->Filter != filter) note = note->Next;
    return note;
}

/* `query`: what the filter is asked for from now on, with its reference, or NULL; `access`:
   whose events it takes, or NULL. FALSE: no memory, and both are still the caller's. */
static BOOL NoteFilter(PVOID filter, LIKE_QUERY *query, BOOL wantsAll, PVOID access)
{
    FILTER_NOTE *note;
    LIKE_QUERY *old = NULL;
    PVOID oldAccess = NULL;
    EnterCriticalSection(g_lock);
    note = NoteOf(filter);
    if (note != NULL) {
        old = note->Query;
        oldAccess = note->Access;
    } else if ((note = (FILTER_NOTE *)ExwbemAllocate(sizeof(*note))) != NULL) {
        note->Filter = filter;
        note->Identity = NULL;
        note->Next = g_filters;
        g_filters = note;
    }
    if (note != NULL) {
        note->Query = query;
        note->WantsAll = wantsAll;
        note->Access = access;
    }
    LeaveCriticalSection(g_lock);
    if (old != NULL) ReleaseLikeQuery(old);
    if (oldAccess != NULL) LocalFree(oldAccess);
    return note != NULL;
}

static void ForgetFilter(PVOID filter)
{
    FILTER_NOTE **place, *note;
    EnterCriticalSection(g_lock);
    for (place = &g_filters; *place != NULL && (*place)->Filter != filter; place = &(*place)->Next) { }
    note = *place;
    if (note != NULL) *place = note->Next;
    LeaveCriticalSection(g_lock);
    if (note == NULL) return;
    if (note->Query != NULL) ReleaseLikeQuery(note->Query);
    if (note->Access != NULL) LocalFree(note->Access);
    if (note->Identity != NULL) CloseHandle(note->Identity);
    ExwbemFree(note);
}

/* The filter's query with LIKE, with a reference, or NULL. */
static LIKE_QUERY *QueryOf(PVOID filter, BOOL *wantsAll)
{
    FILTER_NOTE *note;
    LIKE_QUERY *query = NULL;
    EnterCriticalSection(g_lock);
    note = NoteOf(filter);
    *wantsAll = note != NULL && note->WantsAll;
    if (note != NULL && note->Query != NULL) {
        query = note->Query;
        InterlockedIncrement(&query->References);
    }
    LeaveCriticalSection(g_lock);
    return query;
}

/* Whether the filter takes events from the one whose call this is. */
static BOOL TakesThese(PVOID filter)
{
    const FILTER_NOTE *note;
    BOOL takesThem;
    EnterCriticalSection(g_lock);
    note = NoteOf(filter);
    takesThem = note == NULL || note->Access == NULL || ExwbemMaySend(note->Access);
    LeaveCriticalSection(g_lock);
    return takesThem;
}

/* The method gives a member of the object or nothing at all, as Windows 2000's does:
   "MOV EAX,[ECX+n]; RET" for a program's filter, "XOR EAX,EAX; RET" for a permanent one. */
static BOOL IsGetCallContext(const BYTE *method)
{
    return (method[0] == 0x8B && method[1] == 0x81 && method[6] == 0xC3) || (method[0] == 0x33 && method[1] == 0xC0 && method[2] == 0xC3);
}

/* Who asks with this filter; NULL: that cannot be said. The handle is the note's. */
static HANDLE IdentityOf(PVOID filter)
{
    PVOID method = (*(PVOID **)filter)[FILTER_GET_CALL_CONTEXT];
    HANDLE identity = NULL;
    FILTER_NOTE *note;
    EnterCriticalSection(g_lock);
    note = NoteOf(filter);
    if (note != NULL) {
        if (note->Identity == NULL && IsGetCallContext((const BYTE *)method))
            note->Identity = ExwbemIdentityOfCall(((GET_CALL_CONTEXT)method)(filter));
        identity = note->Identity;
    }
    LeaveCriticalSection(g_lock);
    return identity;
}

/* Whether the event may go to this filter at all. */
static BOOL MayGet(PVOID filter, WBEM_OBJECT *event)
{
    WMI_VALUE descriptor;
    BOOL mayGet = !ExwbemIsProtected(event, &descriptor) || ExwbemIsAllowed(&descriptor, IdentityOf(filter));
    VariantClear(&descriptor);
    return mayGet;
}

/* A text of the event system's (Windows 2000's memory) becomes another one. */
static BOOL ReplaceText(WCHAR **text, LPCWSTR by)
{
    DWORD bytes = ((DWORD)lstrlenW(by) + 1) * sizeof(WCHAR), index;
    WCHAR *changed = (WCHAR *)g_allocate(bytes);
    if (changed == NULL) return FALSE;
    for (index = 0; index < bytes / sizeof(WCHAR); index++) changed[index] = by[index];
    g_free(*text);
    *text = changed;
    return TRUE;
}

/* What the event system is to work with for a filter's text, the caller's to free, and what is
   to be noted of it. */
static HRESULT ReadFilter(PVOID filter, LPCWSTR text, BSTR *forTheService, LIKE_QUERY **query, PVOID *access)
{
    DWORD rest;
    HRESULT result = TakeAccess(text, &rest, access);
    BOOL takesNobodys = result == S_FALSE_;
    *query = NULL;
    *forTheService = NULL;
    if (!takesNobodys && !EXWMI_FAILED(result)) result = ExwbemListenFar(filter, text);
    if (EXWMI_FAILED(result)) return result;
    if (takesNobodys || result == S_OK_) text = kNoEvents;      /* those of another namespace come on their own way */
    else {
        text += rest;
        result = QueryWithoutLike(text, query, forTheService);
        if (result != S_FALSE_) return result;
    }
    *forTheService = SysAllocString(text);
    return *forTheService != NULL ? S_OK_ : WBEM_E_OUT_OF_MEMORY_;
}

/* `text` becomes what the event system is to work with. */
static HRESULT ChangeText(PVOID filter, WCHAR **text)
{
    BSTR forTheService;
    LIKE_QUERY *query;
    PVOID access;
    HRESULT result = ReadFilter(filter, *text, &forTheService, &query, &access);
    if (result == S_OK_ && !(ReplaceText(text, forTheService) && NoteFilter(filter, query, !AsksForSome(forTheService), access)))
        result = WBEM_E_OUT_OF_MEMORY_;
    SysFreeString(forTheService);
    if (result == S_OK_) return S_OK_;
    if (query != NULL) ReleaseLikeQuery(query);
    if (access != NULL) LocalFree(access);
    return result;
}

static HRESULT THISCALL GetCoveringQuery(PVOID filter, WCHAR **language, WCHAR **text, BOOL *isExact, PVOID *expression)
{
    HRESULT result;
    TlsSetValue(g_switchingOnSlot, filter);
    result = ClassOf(filter)->GetCoveringQuery(filter, language, text, isExact, expression);
    TlsSetValue(g_switchingOnSlot, NULL);
    if (EXWMI_FAILED(result)) return result;
    result = ChangeText(filter, text);
    if (EXWMI_FAILED(result)) {                                 /* better no event than one that nobody has asked for */
        g_free(*language);
        g_free(*text);
        *language = *text = NULL;
        if (expression != NULL) {
            g_endExpression(*expression);
            g_free(*expression);
            *expression = NULL;
        }
    }
    return result;
}

static PVOID THISCALL EndFilter(PVOID filter, DWORD flags)
{
    const FILTER_CLASS *class = ClassOf(filter);
    ExwbemForgetFarFilter(filter);
    ForgetFilter(filter);
    return class->End(filter, flags);
}

/* Of those events the filter takes from their sender the ones who asks may get; each with its
   time, for a filter that wants all properties; and those that meet the query with LIKE. */
static HRESULT WINAPI NonFilterIndicate(PVOID filter, LONG count, WBEM_OBJECT **events)
{
    BOOL wantsAll = FALSE;
    LIKE_QUERY *query;
    WBEM_OBJECT **answers;
    HRESULT result = S_OK_;
    LONG index, found = 0;
    if (count > 0 && !TakesThese(filter)) return S_OK_;
    query = count > 0 ? QueryOf(filter, &wantsAll) : NULL;
    if (query == NULL && !wantsAll) {                           /* mostly they go on as they are */
        for (index = 0; index < count && MayGet(filter, events[index]); index++) { }
        if (index >= count) return ClassOf(filter)->NonFilterIndicate(filter, count, events);
    }
    answers = (WBEM_OBJECT **)ExwbemAllocate((SIZE_T)count * sizeof(*answers));
    if (answers != NULL) {
        for (index = 0; index < count; index++) {
            WBEM_OBJECT *event = events[index];
            if (!MayGet(filter, event)) continue;
            if (wantsAll) event = ExwbemTimeEvent(filter, event);
            else event->Methods->AddRef(event);
            if (query == NULL) answers[found++] = event;
            else {
                if (IsAnswer(query, event)) answers[found++] = SelectAsked(query, event);
                event->Methods->Release(event);
            }
        }
        if (found != 0) result = ClassOf(filter)->NonFilterIndicate(filter, found, answers);
        for (index = 0; index < found; index++) answers[index]->Methods->Release(answers[index]);
        ExwbemFree(answers);
    } else {
        result = WBEM_E_OUT_OF_MEMORY_;
    }
    if (query != NULL) ReleaseLikeQuery(query);
    return result;
}

/* For exwbem_farevents.c. A count that was zero belongs to a filter whose end has begun. */
BOOL    ExwbemHoldFilter(PVOID filter)  { return ((COUNT_FILTER)(*(PVOID **)filter)[FILTER_ADD_REF])(filter) > 1; }
void    ExwbemLetFilterGo(PVOID filter) { ((COUNT_FILTER)(*(PVOID **)filter)[FILTER_RELEASE])(filter); }
HRESULT ExwbemGiveToFilter(PVOID filter, LONG count, WBEM_OBJECT **events) { return ClassOf(filter)->NonFilterIndicate(filter, count, events); }

/*---------------------------------------------------------------------------
  The tables of the two classes.
---------------------------------------------------------------------------*/
typedef struct { BYTE *Begin, *End; } MEMORY_PART;

typedef struct {
    BYTE       *Image;
    MEMORY_PART Code, Constants;
} EVENT_SYSTEM;

/* An address or a distance in an instruction, which stands at any place. */
typedef struct { LONG Value; } __attribute__((packed)) INSTRUCTION_PART;
static LONG PartAt(const BYTE *at) { return ((const INSTRUCTION_PART *)at)->Value; }

static BOOL IsIn(const MEMORY_PART *part, const void *address) { return (const BYTE *)address >= part->Begin && (const BYTE *)address < part->End; }

/* What `name` is called through: "JMP [slot]" somewhere in the code. */
static BYTE *JumpTo(const EVENT_SYSTEM *system, LPCSTR name)
{
    PVOID *slot = ExCoreFindImportSlot((HMODULE)system->Image, PARSERS_LIBRARY, name);
    BYTE *at;
    if (slot == NULL) return NULL;
    for (at = system->Code.Begin; at + 6 <= system->Code.End; at++) if (at[0] == 0xFF && at[1] == 0x25 && PartAt(at + 2) == (LONG)(LONG_PTR)slot) return at;
    return NULL;
}

/* Whether there is a "CALL target" in the first bytes of a routine. */
static BOOL Calls(const EVENT_SYSTEM *system, BYTE *routine, const BYTE *target)
{
    BYTE *at, *end = routine + 0x200 < system->Code.End - 5 ? routine + 0x200 : system->Code.End - 5;
    for (at = routine; at < end; at++) if (*at == 0xE8 && PartAt(at + 1) == (LONG)(target - at) - 5) return TRUE;
    return FALSE;
}

/* Whether the code has the table's address somewhere: a constructor puts it into the object.
   Without that, pointers of several tables could look like one. */
static BOOL IsBegin(const EVENT_SYSTEM *system, PVOID *table)
{
    BYTE *at;
    for (at = system->Code.Begin; at + sizeof(PVOID) <= system->Code.End; at++) if (PartAt(at) == (LONG)(LONG_PTR)table) return TRUE;
    return FALSE;
}

/* The parts of a loaded module: its code, and what is neither code nor changes. */
static BOOL FindParts(EVENT_SYSTEM *system)
{
    BYTE *header = system->Image + *(DWORD *)(system->Image + 0x3C);                /* IMAGE_NT_HEADERS */
    BYTE *section = header + 24 + *(WORD *)(header + 20);                           /* IMAGE_SECTION_HEADERs */
    WORD left = *(WORD *)(header + 6);
    for (; left != 0; left--, section += 40) {
        DWORD kind = *(DWORD *)(section + 36);
        MEMORY_PART *part = (kind & 0x20000000u /* IMAGE_SCN_MEM_EXECUTE */) != 0 ? &system->Code :
                            (kind & 0x82000000u /* _MEM_WRITE, _MEM_DISCARDABLE */) == 0 ? &system->Constants : NULL;
        if (part == NULL || part->Begin != NULL) continue;                          /* the first of its kind */
        part->Begin = system->Image + *(DWORD *)(section + 12);
        part->End = part->Begin + *(DWORD *)(section + 8);
    }
    return system->Code.Begin != NULL && system->Constants.Begin != NULL;
}

/* How many tables there are that look like those of a filter; the first two into g_classes. */
static DWORD FindClasses(const EVENT_SYSTEM *system)
{
    const BYTE *parse = JumpTo(system, "?Parse@QL1_Parser@@QAEHPAPAUQL_LEVEL_1_RPN_EXPRESSION@@@Z");
    const BYTE *makeTree = JumpTo(system, "?CreateFromQuery@CEvalTree@@QAEJPAVCContextMetaData@@PAUQL_LEVEL_1_RPN_EXPRESSION@@@Z");
    PVOID *table = (PVOID *)system->Constants.Begin;
    DWORD found = 0, index;
    if (parse == NULL || makeTree == NULL) return 0;
    for (; table + FILTER_METHODS <= (PVOID *)system->Constants.End; table++) {
        for (index = 0; index < FILTER_METHODS && IsIn(&system->Code, table[index]); index++) { }
        if (index < FILTER_METHODS || !Calls(system, (BYTE *)table[FILTER_GET_COVERING_QUERY], parse) ||
            !Calls(system, (BYTE *)table[FILTER_GET_READY_TO_FILTER], makeTree) || !IsBegin(system, table)) continue;
        if (found < 2) g_classes[found].Table = table;
        found++;
    }
    return found;
}

/*---------------------------------------------------------------------------
  Getting in between.
---------------------------------------------------------------------------*/
static BOOL ReplaceMethod(PVOID *place, PVOID method, PVOID *before)
{
    DWORD protection;
    if (!VirtualProtect(place, sizeof(PVOID), 0x04 /* PAGE_READWRITE */, &protection)) return FALSE;
    *before = *place;
    InterlockedExchange((LONG volatile *)place, (LONG)(ULONG_PTR)method);
    VirtualProtect(place, sizeof(PVOID), protection, &protection);
    return TRUE;
}

/* The three methods of one class; all of them or none. */
static BOOL ChangeClass(FILTER_CLASS *class)
{
    PVOID ignored;
    if (!ReplaceMethod(&class->Table[FILTER_DESTRUCTOR], EndFilter, (PVOID *)&class->End)) return FALSE;
    if (ReplaceMethod(&class->Table[FILTER_NON_FILTER_INDICATE], NonFilterIndicate, (PVOID *)&class->NonFilterIndicate)) {
        if (ReplaceMethod(&class->Table[FILTER_GET_COVERING_QUERY], GetCoveringQuery, (PVOID *)&class->GetCoveringQuery)) return TRUE;
        ReplaceMethod(&class->Table[FILTER_NON_FILTER_INDICATE], class->NonFilterIndicate, &ignored);
    }
    ReplaceMethod(&class->Table[FILTER_DESTRUCTOR], class->End, &ignored);
    return FALSE;
}

/* `module`: wbemess.dll, before it has made any object. Runs under a guard: it reads the
   module's insides. */
static void GetInBetween(void *argument)
{
    HMODULE module = (HMODULE)argument, library = GetModuleHandleW(L"wbemcomn.dll");
    EVENT_SYSTEM system = { (BYTE *)module, { NULL, NULL }, { NULL, NULL } };
    if (library == NULL) return;
    g_allocate = (PVOID (__cdecl *)(DWORD))GetProcAddress(library, "?WbemMemAlloc@CWin32DefaultArena@@SAPAXK@Z");
    g_free = (BOOL (__cdecl *)(PVOID))GetProcAddress(library, "?WbemMemFree@CWin32DefaultArena@@SAHPAX@Z");
    g_endExpression = (void (THISCALL *)(PVOID))GetProcAddress(library, "??1QL_LEVEL_1_RPN_EXPRESSION@@QAE@XZ");
    g_switchingOnSlot = TlsAlloc();
    if (g_allocate == NULL || g_free == NULL || g_endExpression == NULL || g_switchingOnSlot == NO_SLOT || !FindParts(&system) ||
        FindClasses(&system) != 2) return;
    /* First the filters: the parser must not take a query nobody looks after. */
    if (!ChangeClass(&g_classes[0]) || !ChangeClass(&g_classes[1])) return;
    if (!ExCoreRedirectImport(module, PARSERS_LIBRARY, "??1QL1_Parser@@UAE@XZ", EndParser, (PVOID *)&g_endParser)) return;
    ExCoreRedirectImport(module, PARSERS_LIBRARY, "??0QL1_Parser@@QAE@PAVCGenLexSource@@@Z", MakeParser, (PVOID *)&g_makeParser);
    ExCoreRedirectImport(module, PARSERS_LIBRARY, "?CreateFromQuery@CEvalTree@@QAEJPAVCContextMetaData@@PBG@Z", MakeTree, (PVOID *)&g_makeTree);
}

void ExwbemPrepareEventSystem(HMODULE module)
{
    static LONG isDone;
    if (InterlockedExchange(&isDone, TRUE)) return;
    InitializeCriticalSection(g_lock);
    ExwbemPrepareFarEvents();
    ExwbemPrepareEventTime();
    /* From now on each has pointers into the other. */
    ExCorePinModuleForProcessLifetime(module);
    ExCorePinModuleForProcessLifetime(g_module);
    ExCoreGuardedCall(GetInBetween, module);
}
