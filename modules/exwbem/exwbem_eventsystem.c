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
  (both exwbem_eventaccess.c) and its EventNamespace (exwbem_farevents.c). What an event says
  about who may get it counts, unless its provider has said that this one may have them all
  (exwbem_admission.c).

  WHAT WINDOWS 2000 DOES (wbemess.dll 1.50.1085.100, read with its symbols)
  --------------------------------------------------------------------------
  Every query is an object of CPermanentFilter or CTempFilter, both made from
  CGenericFilter. Wherever its text is looked at, QL1_Parser of wbemcomn.dll takes it apart.
  Some of the object's virtual methods matter here, and one of its members:
      GetCoveringQuery   gives the query, as text and taken apart. With it the event system
                         tells the sources of events what is wanted, and looks at an event
                         itself where a source has not;
      NonFilterIndicate  gets the events that meet the query. From here they go to the
                         counting or to the consumers, with the properties asked for;
      GetCallContext     gives the call a program has asked the query with. Right before a
                         provider is asked whether somebody may listen, it is called for him;
      GetReady, GetNonFilteringSink, IsPermanent
                         are only called when it is switched on or off;
      the maker's SID    is in the object of a permanent subscription; its name is in front of
                         that.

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
    - While a provider has still to be asked about a filter, the filter's events are kept, and
      not dropped as Windows 2000 does it (exwbem_keptevents.c).
  The methods are changed in the tables of the two classes. A table is recognised by what its
  methods call, by the names of wbemcomn.dll's functions; unless there are exactly two, nothing
  is changed, and LIKE stays unknown there. Where the maker's SID is shows the code that hands
  it to a provider (GetEventFilter, the member, GetLengthSid).
===========================================================================*/
#include "exwbem_query.h"
#include "exwbem_eventsystem.h"
#include "exwbem_subscription.h"
#include "exwbem_providers.h"
#include "exwmiclient.h"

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
__declspec(dllimport) DWORD   WINAPI GetCurrentThreadId(void);
__declspec(dllimport) DWORD   WINAPI TlsAlloc(void);
__declspec(dllimport) BOOL    WINAPI TlsSetValue(DWORD slot, PVOID value);
__declspec(dllimport) PVOID   WINAPI TlsGetValue(DWORD slot);
__declspec(dllimport) HANDLE  WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) HANDLE  WINAPI LocalFree(HANDLE memory);
__declspec(dllimport) HRESULT WINAPI CoGetCallContext(const EXWMI_GUID *interfaceId, PVOID *object);
__declspec(dllimport) BOOL    WINAPI IsValidSid(PVOID sid);
__declspec(dllimport) DWORD   WINAPI GetLengthSid(PVOID sid);
__declspec(dllimport) BOOL    WINAPI ConvertStringSidToSidW(LPCWSTR text, PVOID *sid);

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
static WCHAR *(THISCALL *g_copyName)(PVOID name);               /* a CInternalString's text, to be freed with g_free */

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

static DWORD           g_lock[6];                               /* CRITICAL_SECTION: the list */
static CHANGED_SOURCE *g_sources;
static DWORD           g_switchingOnSlot = NO_SLOT;             /* a thread's: not NULL while it is in GetCoveringQuery */
static DWORD           g_gettingReadySlot = NO_SLOT;            /* a thread's: the filter that is switched on next */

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

/* Whether the text may name somebody as a subscription's maker. That is for this service alone
   to say (exwbem_farevents.c), which is the system: anybody else would listen as somebody he is
   not. A subscription names nobody, its object does. */
static BOOL MayNameMaker(void)
{
    static const EXWMI_GUID serverSecurity = { 0x0000013E, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    PVOID filter = TlsGetValue(g_switchingOnSlot);
    COM_UNKNOWN *call;
    BOOL isSystems;
    if (filter != NULL) return !ExwbemIsPermanent(filter) && ExwbemIsCallOfSystem(ExwbemCallOfFilter(filter));
    if (EXWMI_FAILED(CoGetCallContext(&serverSecurity, (PVOID *)&call))) return TRUE;
    isSystems = ExwbemIsCallOfSystem(call);
    call->Methods->Release(call);
    return isSystems;
}

/* The one a text names, for the caller to free with LocalFree; NULL: it does not name one, or
   may not, or it says that nobody knows him. `rest` as above, 0: it says nothing. */
static HRESULT TakeMaker(LPCWSTR text, DWORD *rest, PVOID *maker)
{
    DWORD begin, length, whole;
    BSTR written;
    BOOL isSid;
    *rest = 0;
    *maker = NULL;
    if (!ExwbemSplitMaker(text, &begin, &length, &whole) || !MayNameMaker()) return S_OK_;
    if (length == 0) {
        *rest = whole;
        return S_OK_;
    }
    written = SysAllocStringLen(text + begin, length);
    if (written == NULL) return WBEM_E_OUT_OF_MEMORY_;
    isSid = ConvertStringSidToSidW(written, maker);
    SysFreeString(written);
    *rest = whole;
    return isSid ? S_OK_ : WBEM_E_INVALID_PARAMETER_;
}

BOOL ExwbemIsForSubscription(LPCWSTR query)
{
    DWORD begin, length, before = 0, rest;
    if (query == NULL) return FALSE;
    ExwbemSplitAccess(query, &begin, &length, &before);
    return ExwbemSplitMaker(query + before, &begin, &length, &rest) && MayNameMaker();
}

/* What the service is to read for a filter's or a program's text, the caller's to free;
   S_FALSE_: the text as it is. A filter is looked at with its real query when it is written.
   When it is switched on, one that waits for the events of another namespace, or takes
   nobody's, has a query no event meets. */
static HRESULT TextForTheService(LPCWSTR text, BSTR *forTheService)
{
    DWORD begin, length, rest, part = 0;
    PVOID access, maker;
    LIKE_QUERY *query;
    BOOL isFar, takesNobodys;
    HRESULT result = TakeAccess(text, &rest, &access);
    if (EXWMI_FAILED(result)) return result;
    takesNobodys = result == S_FALSE_;
    if (access != NULL) LocalFree(access);
    result = TakeMaker(text + rest, &part, &maker);
    if (EXWMI_FAILED(result)) return result;
    if (maker != NULL) LocalFree(maker);
    rest += part;
    isFar = ExwbemSplitFarQuery(text + rest, &begin, &length, &part);
    if (isFar) rest += part;
    text = (isFar || takesNobodys) && TlsGetValue(g_switchingOnSlot) != NULL ? kNoEvents : text + rest;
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
enum { FILTER_ADD_REF = 1, FILTER_RELEASE = 2, FILTER_DESTRUCTOR = 5, FILTER_GET_COVERING_QUERY = 8, FILTER_GET_SINK = 9, FILTER_GET_READY = 10,
       FILTER_GET_READY_TO_FILTER = 11, FILTER_IS_PERMANENT = 12, FILTER_GET_CALL_CONTEXT = 14, FILTER_NON_FILTER_INDICATE = 16, FILTER_METHODS };

typedef ULONG   (WINAPI   *COUNT_FILTER)(PVOID filter);
typedef PVOID   (THISCALL *END_FILTER)(PVOID filter, DWORD flags);
typedef HRESULT (THISCALL *GET_COVERING_QUERY)(PVOID filter, WCHAR **language, WCHAR **text, BOOL *isExact, PVOID *expression);
typedef HRESULT (WINAPI   *NON_FILTER_INDICATE)(PVOID filter, LONG count, WBEM_OBJECT **events);
typedef PVOID   (THISCALL *GET_CALL_CONTEXT)(PVOID filter);
typedef PVOID   (THISCALL *GET_SINK)(PVOID filter);
typedef HRESULT (THISCALL *GET_READY)(PVOID filter, LPCWSTR text, PVOID expression);
typedef BOOL    (THISCALL *IS_PERMANENT)(PVOID filter);

/* The two classes, with the methods they had. */
typedef struct {
    PVOID              *Table;
    END_FILTER          End;
    GET_COVERING_QUERY  GetCoveringQuery;
    NON_FILTER_INDICATE NonFilterIndicate;
    GET_CALL_CONTEXT    GetCallContext;
    GET_SINK            GetSink;
    GET_READY           GetReady;
    IS_PERMANENT        IsPermanent;
} FILTER_CLASS;
static FILTER_CLASS g_classes[2];
static DWORD        g_makersPlace;                              /* of the pointer to the SID in a permanent filter; 0: not known */

static const FILTER_CLASS *ClassOf(PVOID filter) { return &g_classes[*(PVOID **)filter == g_classes[1].Table]; }

/*---------------------------------------------------------------------------
  Who asks.
---------------------------------------------------------------------------*/
/* The two methods as Windows 2000 has them: "MOV EAX,[ECX+n]; RET" for a program's filter,
   "XOR EAX,EAX; RET" for a permanent one. */
static BOOL IsGetCallContext(const BYTE *method) { return method[0] == 0x8B && method[1] == 0x81 && method[6] == 0xC3; }
static BOOL IsGetNoContext(const BYTE *method)   { return method[0] == 0x33 && method[1] == 0xC0 && method[2] == 0xC3; }

BOOL ExwbemIsPermanent(PVOID filter) { return IsGetNoContext((const BYTE *)ClassOf(filter)->GetCallContext); }

PVOID ExwbemCallOfFilter(PVOID filter)
{
    GET_CALL_CONTEXT method = ClassOf(filter)->GetCallContext;
    return IsGetCallContext((const BYTE *)method) ? method(filter) : NULL;
}

HANDLE ExwbemIdentityBehind(PVOID filter)
{
    const BYTE *method = (const BYTE *)ClassOf(filter)->GetCallContext;
    return IsGetCallContext(method) || IsGetNoContext(method) ? ExwbemIdentityOfCall(ExwbemCallOfFilter(filter)) : NULL;
}

/* A permanent filter's own name, or the one the event system has given a program's: eight
   digits, in front of which Windows XP writes a "$". */
BSTR ExwbemNameOfFilter(PVOID filter)
{
    BSTR name;
    BOOL isPermanent = ExwbemIsPermanent(filter);
    WCHAR *copy = g_makersPlace != 0 && g_copyName != NULL ? g_copyName((BYTE *)filter + g_makersPlace - sizeof(PVOID)) : NULL;
    DWORD length = copy != NULL ? (DWORD)lstrlenW(copy) : 0, sign = isPermanent ? 0 : 1;
    if (copy == NULL) return NULL;
    name = SysAllocStringLen(NULL, sign + length);
    if (name != NULL) {
        name[0] = '$';
        ExWmiCopyBytes(name + sign, copy, (length + 1) * sizeof(WCHAR));
    }
    g_free(copy);
    return name;
}

static PVOID THISCALL GetCallContext(PVOID filter)
{
    ExwbemProviderIsAsked(filter);
    return ClassOf(filter)->GetCallContext(filter);
}

/* A copy for LocalFree; NULL without memory, or when it is none. */
static PVOID CopySidOf(PVOID sid)
{
    DWORD bytes;
    PVOID copy;
    if (sid == NULL || !IsValidSid(sid)) return NULL;
    bytes = GetLengthSid(sid);
    copy = LocalAlloc(0, bytes);
    if (copy != NULL) ExWmiCopyBytes(copy, sid, bytes);
    return copy;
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

/* The maker of a permanent filter, of which the object tells, or of the one behind a filter of
   this service's own, of whom the text does. */
static HRESULT TakeMakerOf(PVOID filter, LPCWSTR text, DWORD *rest, PVOID *maker)
{
    if (!ExwbemIsPermanent(filter)) return TakeMaker(text, rest, maker);
    *rest = 0;
    *maker = g_makersPlace != 0 ? CopySidOf(*(PVOID *)((BYTE *)filter + g_makersPlace)) : NULL;
    return S_OK_;
}

/* What a filter's text says, and with which query the event system is to work. When it fails
   there is nothing to free. */
static HRESULT ReadFilter(PVOID filter, LPCWSTR text, FILTER_FACTS *facts)
{
    DWORD rest, part, begin, length;
    HRESULT result;
    ExwbemNoFacts(facts);
    result = TakeAccess(text, &rest, &facts->Access);
    facts->TakesNobodys = result == S_FALSE_;
    if (!EXWMI_FAILED(result)) result = TakeMakerOf(filter, text + rest, &part, &facts->Maker);
    if (!EXWMI_FAILED(result)) {
        LPCWSTR asked = text + rest + part, forTheService = asked;
        BOOL isFar = ExwbemSplitFarQuery(asked, &begin, &length, &part);
        facts->IsSubscriptions = asked != text + rest;
        if (isFar) {
            facts->FarNamespace = SysAllocStringLen(asked + begin, length);
            asked += part;
        }
        if (isFar || facts->TakesNobodys) forTheService = kNoEvents;            /* those of another namespace come on their own way */
        facts->Asked = SysAllocString(asked);
        result = facts->Asked != NULL && (!isFar || facts->FarNamespace != NULL) ? QueryWithoutLike(forTheService, &facts->Query, &facts->Text)
                                                                                 : WBEM_E_OUT_OF_MEMORY_;
        if (result == S_FALSE_) {
            facts->Text = SysAllocString(forTheService);
            result = facts->Text != NULL ? S_OK_ : WBEM_E_OUT_OF_MEMORY_;
        }
        if (isFar && !facts->TakesNobodys && !EXWMI_FAILED(result)) result = ExwbemListenFar(filter, text, facts->Maker);
    }
    if (EXWMI_FAILED(result)) ExwbemFreeFacts(facts);
    else facts->WantsAll = !AsksForSome(facts->Text);
    return result;
}

/* `text` becomes what the event system is to work with. */
static HRESULT ChangeText(PVOID filter, WCHAR **text)
{
    FILTER_FACTS facts;
    HRESULT result = ReadFilter(filter, *text, &facts);
    if (EXWMI_FAILED(result)) return result;
    if (ReplaceText(text, facts.Text) && ExwbemNoteFilter(filter, &facts)) return S_OK_;
    ExwbemFreeFacts(&facts);
    return WBEM_E_OUT_OF_MEMORY_;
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

/*---------------------------------------------------------------------------
  Switched on and off. The event system calls the three methods below only for that:
      CEssNamespace::ActivateFilter      GetReady, GetNonFilteringSink; and when it fails after
                                         that, IsPermanent, to write it into the event log;
      CEssNamespace::DeactivateFilter    GetNonFilteringSink alone.
---------------------------------------------------------------------------*/
static HRESULT THISCALL GetReady(PVOID filter, LPCWSTR text, PVOID expression)
{
    HRESULT result = ClassOf(filter)->GetReady(filter, text, expression);
    TlsSetValue(g_gettingReadySlot, EXWMI_SUCCEEDED(result) ? filter : NULL);
    return result;
}

static PVOID THISCALL GetNonFilteringSink(PVOID filter)
{
    if (TlsGetValue(g_gettingReadySlot) == filter) ExwbemFilterIsOn(filter);
    else ExwbemFilterIsOff(filter);
    TlsSetValue(g_gettingReadySlot, NULL);
    return ClassOf(filter)->GetSink(filter);
}

static BOOL THISCALL IsPermanent(PVOID filter)
{
    ExwbemFilterHasFailed(filter);
    return ClassOf(filter)->IsPermanent(filter);
}

static PVOID THISCALL EndFilter(PVOID filter, DWORD flags)
{
    const FILTER_CLASS *class = ClassOf(filter);
    ExwbemForgetFarFilter(filter);
    ExwbemForgetFilter(filter);
    return class->End(filter, flags);
}

/* The ones who asks may get; each with its time, for a filter that wants all properties; and
   those that meet the query with LIKE. */
HRESULT ExwbemPassOn(PVOID filter, LONG count, WBEM_OBJECT **events)
{
    BOOL wantsAll = FALSE;
    LIKE_QUERY *query;
    WBEM_OBJECT **answers;
    HRESULT result = S_OK_;
    LONG index, found = 0;
    query = count > 0 ? ExwbemQueryOfFilter(filter, &wantsAll) : NULL;
    if (query == NULL && !wantsAll) {                           /* mostly they go on as they are */
        for (index = 0; index < count && ExwbemMayGet(filter, events[index]); index++) { }
        if (index >= count) return ClassOf(filter)->NonFilterIndicate(filter, count, events);
    }
    answers = (WBEM_OBJECT **)ExwbemAllocate((SIZE_T)count * sizeof(*answers));
    if (answers != NULL) {
        for (index = 0; index < count; index++) {
            WBEM_OBJECT *event = events[index];
            if (!ExwbemMayGet(filter, event)) continue;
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

/* Those events the filter takes from their sender, now or when all providers have been asked. */
static HRESULT WINAPI NonFilterIndicate(PVOID filter, LONG count, WBEM_OBJECT **events)
{
    if (count > 0 && (!ExwbemTakesThese(filter) || ExwbemKeepEvents(filter, count, events))) return S_OK_;
    return ExwbemPassOn(filter, count, events);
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

/* Where a permanent filter has the pointer to its maker's SID: CEventProviderCache::CRecord::
   ActualExecNewQuery takes it from the object GetEventFilter gives, and asks for its length:
       CALL [reg+18h]   MOV EAX,[EAX+n]   TEST EAX,EAX   ...   CALL [GetLengthSid]
   0: there is no such place, or there are several. */
static DWORD FindMakersPlace(const EVENT_SYSTEM *system)
{
    PVOID *slot = ExCoreFindImportSlot((HMODULE)system->Image, "advapi32.dll", "GetLengthSid");
    DWORD place = 0;
    const BYTE *at;
    if (slot == NULL) return 0;
    for (at = system->Code.Begin; at + 32 <= system->Code.End; at++) {
        DWORD further;
        if (at[0] != 0xFF || (at[1] & 0xF8) != 0x50 || at[2] != 0x18 || at[3] != 0x8B || at[4] != 0x40 || at[6] != 0x85 || at[7] != 0xC0) continue;
        for (further = 8; further < 24 && !(at[further] == 0xFF && at[further + 1] == 0x15 && PartAt(at + further + 2) == (LONG)(LONG_PTR)slot); further++) { }
        if (further == 24 || at[5] == 0) continue;
        if (place != 0 && place != at[5]) return 0;
        place = at[5];
    }
    return place;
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

/* The methods of one class; all of them or none. */
static BOOL ChangeClass(FILTER_CLASS *class)
{
    const struct { DWORD Place; PVOID Method, *Before; } changes[] = {
        { FILTER_DESTRUCTOR,          EndFilter,         (PVOID *)&class->End },
        { FILTER_GET_CALL_CONTEXT,    GetCallContext,    (PVOID *)&class->GetCallContext },
        { FILTER_NON_FILTER_INDICATE, NonFilterIndicate, (PVOID *)&class->NonFilterIndicate },
        { FILTER_GET_COVERING_QUERY,  GetCoveringQuery,  (PVOID *)&class->GetCoveringQuery },
        { FILTER_GET_SINK,            GetNonFilteringSink, (PVOID *)&class->GetSink },
        { FILTER_GET_READY,           GetReady,          (PVOID *)&class->GetReady },
        { FILTER_IS_PERMANENT,        IsPermanent,       (PVOID *)&class->IsPermanent }
    };
    DWORD count = sizeof(changes) / sizeof(changes[0]), done;
    PVOID ignored;
    for (done = 0; done < count && ReplaceMethod(&class->Table[changes[done].Place], changes[done].Method, changes[done].Before); done++) { }
    if (done == count) return TRUE;
    while (done-- > 0) ReplaceMethod(&class->Table[changes[done].Place], *changes[done].Before, &ignored);
    return FALSE;
}

/*---------------------------------------------------------------------------
  The questions to the providers that are open (exwbem_keptevents.c). The event system counts
  them in the filter, with InterlockedIncrement and InterlockedDecrement:
      CALL [reg+18h]   ADD EAX,n   PUSH EAX   CALL [Interlocked...]
  the first call is GetEventFilter's. At these two places they are counted here instead, and the
  number in the filter stays 0. It is changed by the event system only where a provider takes
  back what it has said: then the filter gets no events any more.
---------------------------------------------------------------------------*/
typedef LONG (WINAPI *CHANGE_NUMBER)(LONG volatile *number);

static CHANGE_NUMBER g_increment, g_decrement;
static const BYTE   *g_questionBegins, *g_questionEnds;         /* where the two calls return to */
static DWORD         g_questionsPlace;                          /* of the number in a filter */

static LONG WINAPI IncrementNumber(LONG volatile *number)
{
    if (__builtin_return_address(0) == g_questionBegins && ExwbemQuestionBegins((BYTE *)number - g_questionsPlace)) return 1;
    return g_increment(number);
}

static LONG WINAPI DecrementNumber(LONG volatile *number)
{
    if (__builtin_return_address(0) == g_questionEnds && ExwbemQuestionEnds((BYTE *)number - g_questionsPlace)) return 0;
    return g_decrement(number);
}

/* Where such a call of `name` returns to, and the number's place; NULL: there is none, or there
   are several. */
static const BYTE *FindCounting(const EVENT_SYSTEM *system, LPCSTR name, DWORD *place)
{
    static const BYTE addAndPush[] = { 0x83, 0xC0, 0, 0x50, 0xFF, 0x15 };
    PVOID *slot = ExCoreFindImportSlot((HMODULE)system->Image, "kernel32.dll", name);
    const BYTE *at, *found = NULL;
    DWORD index;
    if (slot == NULL) return NULL;
    for (at = system->Code.Begin; at + 13 <= system->Code.End; at++) {
        if (at[0] != 0xFF || (at[1] & 0xF8) != 0x50 || at[2] != 0x18 || PartAt(at + 9) != (LONG)(LONG_PTR)slot) continue;
        for (index = 0; index < sizeof(addAndPush) && (index == 2 || at[3 + index] == addAndPush[index]); index++) { }
        if (index < sizeof(addAndPush)) continue;
        if (found != NULL) return NULL;
        found = at + 13;
        *place = at[5];
    }
    return found;
}

/* The end first: a question that has begun here must be able to end here. */
static void CountQuestions(const EVENT_SYSTEM *system)
{
    DWORD place;
    g_questionBegins = FindCounting(system, "InterlockedIncrement", &g_questionsPlace);
    g_questionEnds = FindCounting(system, "InterlockedDecrement", &place);
    if (g_questionBegins == NULL || g_questionEnds == NULL || g_questionsPlace != place) return;
    if (ExCoreRedirectImport((HMODULE)system->Image, "kernel32.dll", "InterlockedDecrement", DecrementNumber, (PVOID *)&g_decrement))
        ExCoreRedirectImport((HMODULE)system->Image, "kernel32.dll", "InterlockedIncrement", IncrementNumber, (PVOID *)&g_increment);
}

/*---------------------------------------------------------------------------
  The threads that give events to permanent consumers (CEventQueue, a CExecQueue of
  wbemcomn.dll's): Windows XP tells when one comes and goes.
---------------------------------------------------------------------------*/
static void (THISCALL *g_initializeThread)(PVOID queue);
static void (THISCALL *g_uninitializeThread)(PVOID queue);

static void TellOfThread(LPCWSTR className)
{
    SELF_EVENT *event = ExwbemBeginEvent(className);
    ExwbemPutNumber(event, L"ThreadId", GetCurrentThreadId());
    ExwbemGiveEvent(event);
}

static void THISCALL InitializeThread(PVOID queue)
{
    g_initializeThread(queue);
    TellOfThread(L"MSFT_WmiThreadPoolThreadCreated");
}

static void THISCALL UninitializeThread(PVOID queue)
{
    TellOfThread(L"MSFT_WmiThreadPoolThreadDeleted");
    g_uninitializeThread(queue);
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
    g_copyName = (WCHAR *(THISCALL *)(PVOID))GetProcAddress(library, "?CreateLPWSTRCopy@CInternalString@@QBEPAGXZ");
    g_switchingOnSlot = TlsAlloc();
    g_gettingReadySlot = TlsAlloc();
    if (g_allocate == NULL || g_free == NULL || g_endExpression == NULL || g_switchingOnSlot == NO_SLOT || g_gettingReadySlot == NO_SLOT ||
        !ExwbemPrepareFilterNotes() || !FindParts(&system) || FindClasses(&system) != 2) return;
    g_makersPlace = FindMakersPlace(&system);
    /* First the filters: the parser must not take a query nobody looks after. */
    if (!ChangeClass(&g_classes[0]) || !ChangeClass(&g_classes[1])) return;
    CountQuestions(&system);
    if (!ExCoreRedirectImport(module, PARSERS_LIBRARY, "??1QL1_Parser@@UAE@XZ", EndParser, (PVOID *)&g_endParser)) return;
    ExCoreRedirectImport(module, PARSERS_LIBRARY, "??0QL1_Parser@@QAE@PAVCGenLexSource@@@Z", MakeParser, (PVOID *)&g_makeParser);
    ExCoreRedirectImport(module, PARSERS_LIBRARY, "?CreateFromQuery@CEvalTree@@QAEJPAVCContextMetaData@@PBG@Z", MakeTree, (PVOID *)&g_makeTree);
    ExCoreRedirectImport(module, PARSERS_LIBRARY, "?InitializeThread@CExecQueue@@MAEXXZ", InitializeThread, (PVOID *)&g_initializeThread);
    ExCoreRedirectImport(module, PARSERS_LIBRARY, "?UninitializeThread@CExecQueue@@MAEXXZ", UninitializeThread, (PVOID *)&g_uninitializeThread);
}

void ExwbemPrepareEventSystem(HMODULE module)
{
    static LONG isDone;
    if (InterlockedExchange(&isDone, TRUE)) return;
    InitializeCriticalSection(g_lock);
    ExwbemPrepareKeptEvents();
    ExwbemPrepareFarEvents();
    ExwbemPrepareEventTime();
    /* From now on each has pointers into the other. */
    ExCorePinModuleForProcessLifetime(module);
    ExCorePinModuleForProcessLifetime(g_module);
    ExCoreGuardedCall(GetInBetween, module);
}
