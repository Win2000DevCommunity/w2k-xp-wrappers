/*===========================================================================
  exwbem_eventsystem_hostdriver.c -- what ExWbem.dll adds to WMI's event system, on the build
  host: queries with LIKE, filters for the events of another namespace and for those of some
  senders only, events with their time and with a say who may get them, what a provider says of
  who listens and what becomes of the events until it has said it, and what is told of a filter
  that is switched on and off.
  exwbem_eventsystem_hosttest.py builds this 32-bit, with the address and undefined behaviour
  sanitizers, and talks to it.

  modules/exwbem/exwbem_eventsystem.c, with exwbem_filternotes.c and exwbem_keptevents.c, gets
  in between two modules of Windows 2000's. Here is a model of them:
      wbemess.dll    an image in memory with its headers, the imports from wbemcomn.dll, the
                     tables of its classes, and code: a jump to a function of this file for
                     each routine, with the calls behind it that the real one has, and the two
                     places that count a filter's open questions as they are;
      wbemcomn.dll   the memory both use, and a parser that knows no LIKE.
  The model calls its own parts as wbemess.dll does, through the imports and the tables, so
  what the module has put there is called. The files beside it (exwbem_farevents.c,
  exwbem_eventtime.c, exwbem_eventaccess.c, exwbem_maker.c, exwbem_select.c,
  exwbem_selfevents.c, exwbem_subsystem.c) are models here, too: they say what they have been
  asked for.

  One command a line, its words divided by tabs; texts as their characters' hexadecimal
  numbers. One line for an answer:
      OBJECT ...                 a WMI object (exwbem_hostmodel.c): "ok"
      LOAD kind                  the image, and the module gets in between. "usual"; "one": a
                                 table of a filter's class is missing; "three": there is one
                                 too many; "locked": its pages cannot be written; "uncounted":
                                 nothing counts open questions; "twice": one thing more does;
                                 "apart": the two places count different numbers. Says how
                                 many of the tables' places have changed, of wbemcomn.dll's
                                 imports and of kernel32.dll's
      FILTER number class text   a filter of the class 0, a program's, or 1, a permanent one's:
                                 "ok"
      CALLER number user         ... whose query this user has asked (1 to 31), or who has made
                                 it, for a permanent one; 0: the system, or nobody knows: "ok"
      ENTER namespace sink       the service's core has something for the event system to do
                                 there, with a sink (1 to 9) somebody begins to listen; 0:
                                 nobody does; "-": the event system does it on its own: "ok"
      LEAVE listens              ... and that is done; 0: he does not listen: "ok"
      ON number how              the filter is switched on: "ok", or how it fails: "unready",
                                 "unpolled". Says that, or "refused" or "memory"
      OFF number                 it is switched off: "ok"
      SAYS number answer when    a provider is asked whether the one behind the filter may
                                 listen, and says this HRESULT; "first", or "later", one of
                                 programs that has come later. Says whether it was asked about
                                 this filter, and how many bytes of a SID it got
      UNASKED number             a provider that cannot be asked is told of its query: "ok"
      ASK number                 a provider is going to be asked about the filter: "ok"
      ANSWER number              it has been, and has said yes: the events that go on now
      TAKE-BACK number           a provider takes back what it has said: "ok"
      WHILE number what object,...   when the next event goes on to the filter these come for it,
                                 in another thread ("events"), or a provider is going to be asked
                                 once more ("question"): "ok"
      EVENTS                     what has been told since the last time, or "none": each with
                                 its class and its values, "?" in front of one of which it is
                                 not known yet; "ended:sink" when somebody's listening is
      QUERY-OF sink              the namespace and the query the one with it listens to, or "no"
      THREAD comes               a thread of the event system's comes (1) or goes (0): "ok"
      FOR-SUBSCRIPTION user text whether this query, from this user, is asked by the service
                                 itself for a permanent subscription
      PROTECT object users       only these may get the event, a bit for each user, and the
                                 lowest for the system; -1: everybody, as at first: "ok"
      IDENTITIES                 how many identities have been asked for, and how many of them
                                 have not been given back
      SENDER user                from now on the events come from this user (0: from a provider
                                 in the service, or from WMI itself): "ok". A filter's
                                 EventAccess is a letter for each one it takes: "bd" the users
                                 2 and 4; "?" is no security descriptor
      READY number               its query is asked for: the text it gives and the one the
                                 parser has read, or "refused" or "memory"
      TEXT number                the same without the parser
      CHECK number               its query is looked at, as when somebody writes the filter:
                                 what the parser has read, or "refused" or "memory"
      FAR number                 the text the filter listens with in another namespace, or "no"
      TELL number object,...     events that meet its query: those that go on, or "none"; "t"
                                 behind one that has got its time, "s" behind one of which
                                 only some properties go on, "c" behind a copy
      END number                 the filter goes: "ok"
      GIVE number object,...     events from the other namespace: the same
      TREE text                  a condition from a text alone: what the parser has read
      WITHOUT-MEMORY number objects    READY and TELL with each request for memory failing in
                                 turn: how many there were; "wrong" when something is not
                                 as it must be
      KEPT-WITHOUT-MEMORY number objects    the same, and a provider is asked meanwhile
      BLOCKS                     how many blocks of memory have not been given back
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "exwbem_hostmodel.h"
#include "exwbem_eventsystem.h"
#include "exwbem_subscription.h"
#include "exwbem_providers.h"
#include "exwmiclient.h"

#define THISCALL                __attribute__((thiscall))
DWORD GetLengthSid(PVOID sid);
BOOL  EqualSid(PVOID one, PVOID other);
#define WBEM_E_UNPARSABLE       ((HRESULT)0x80041058L)

/*---------------------------------------------------------------------------
  The image.
---------------------------------------------------------------------------*/
#define CODE_AT                 0x1000u
#define CONSTANTS_AT            0x8000u
#define IMAGE_BYTES             0xA000u
#define ROUTINE_BYTES           0x240u          /* more than the module looks at */
#define TABLE_PLACES            17u

enum { MAKE_PARSER, END_PARSER, PARSE, TREE_FROM_EXPRESSION, TREE_FROM_TEXT, THREAD_BEGINS, THREAD_ENDS, IMPORTS };
static const char *const kImportNames[IMPORTS] = {
    "??0QL1_Parser@@QAE@PAVCGenLexSource@@@Z", "??1QL1_Parser@@UAE@XZ", "?Parse@QL1_Parser@@QAEHPAPAUQL_LEVEL_1_RPN_EXPRESSION@@@Z",
    "?CreateFromQuery@CEvalTree@@QAEJPAVCContextMetaData@@PAUQL_LEVEL_1_RPN_EXPRESSION@@@Z",
    "?CreateFromQuery@CEvalTree@@QAEJPAVCContextMetaData@@PBG@Z",
    "?InitializeThread@CExecQueue@@MAEXXZ", "?UninitializeThread@CExecQueue@@MAEXXZ"
};
static BYTE  *g_image, *g_codeEnd, *g_constantsEnd;
static PVOID *g_slots;                          /* the imports' addresses */
static PVOID *g_lengthSlot;                     /* ... the one from advapi32.dll */
static PVOID *g_countSlots;                     /* ... and kernel32.dll's InterlockedIncrement and InterlockedDecrement */
static BYTE  *g_counting[2];                    /* the two places that call them for a filter */
static BYTE  *g_thunks[IMPORTS];                /* "JMP [slot]" */
static PVOID *g_tables[3];
static PVOID  g_firstTables[3][TABLE_PLACES], g_firstSlots[IMPORTS], g_firstCountSlots[2];
static BOOL   g_isLocked;

static void Put32(BYTE *at, DWORD value) { memcpy(at, &value, 4); }
static void PutPointer(BYTE *at, const void *pointer) { Put32(at, (DWORD)(ULONG_PTR)pointer); }

static BYTE *PutBranch(BYTE *at, BYTE code, const void *target)
{
    *at = code;                                 /* 0xE8: CALL, 0xE9: JMP */
    Put32(at + 1, (DWORD)((const BYTE *)target - at - 5));
    return at + 5;
}

/* A routine that is `function`, and seems to call an import (IMPORTS: none). */
static BYTE *PutRoutine(const void *function, DWORD calls, DWORD callAt)
{
    BYTE *routine = g_codeEnd;
    PutBranch(routine, 0xE9, function);
    if (calls != IMPORTS) PutBranch(routine + callAt, 0xE8, g_thunks[calls]);
    g_codeEnd += ROUTINE_BYTES;
    return routine;
}

/*---------------------------------------------------------------------------
  wbemcomn.dll's part.
---------------------------------------------------------------------------*/
static PVOID ModelAllocate(DWORD bytes) { return TakeBlock(bytes); }
static BOOL  ModelFree(PVOID memory) { GiveBlock(memory); return TRUE; }
static void THISCALL ModelEndExpression(PVOID expression) { if (expression == NULL) abort(); }

static WCHAR *ModelCopy(LPCWSTR text)
{
    WCHAR *copy = (WCHAR *)ModelAllocate(((DWORD)lstrlenW(text) + 1) * 2);
    if (copy != NULL) memcpy(copy, text, ((size_t)lstrlenW(text) + 1) * 2);
    return copy;
}

typedef struct _SOURCE SOURCE;
typedef struct {
    WCHAR (THISCALL *NextCharacter)(SOURCE *self);
    void  (THISCALL *PushBack)(SOURCE *self, WCHAR character);
    void  (THISCALL *Reset)(SOURCE *self);
} SOURCE_METHODS;
struct _SOURCE { const SOURCE_METHODS *Methods; LPCWSTR At, Text; };

static WCHAR THISCALL NextCharacter(SOURCE *self) { return *self->At++; }
static void  THISCALL PushBack(SOURCE *self, WCHAR character) { (void)character; self->At--; }
static void  THISCALL ResetSource(SOURCE *self) { self->At = self->Text; }
static const SOURCE_METHODS kSourceMethods = { NextCharacter, PushBack, ResetSource };

typedef struct { SOURCE *Source; DWORD IsAlive; } PARSER;
static long g_parsers;                          /* that are alive */

static PVOID THISCALL ModelMakeParser(PVOID self, SOURCE *source)
{
    ((PARSER *)self)->Source = source;
    ((PARSER *)self)->IsAlive = 0x600D;
    g_parsers++;
    return self;
}
static void THISCALL ModelEndParser(PVOID self)
{
    if (((PARSER *)self)->IsAlive != 0x600D) abort();
    ((PARSER *)self)->IsAlive = 0;
    g_parsers--;
}

/* The words outside quotation marks; TRUE when LIKE is among them. */
static BOOL KnowsNot(LPCWSTR text)
{
    static const char like[] = "like";
    while (*text != 0) {
        if (*text == '"' || *text == '\'') {
            WCHAR mark = *text++;
            for (; *text != 0 && *text != mark; text++) if (*text == '\\' && text[1] != 0) text++;
            if (*text != 0) text++;
        } else if ((*text | 0x20) >= 'a' && (*text | 0x20) <= 'z') {
            DWORD length = 0, same = 0;
            for (; ((*text | 0x20) >= 'a' && (*text | 0x20) <= 'z') || (*text >= '0' && *text <= '9') || *text == '_' || *text >= 0x80; text++, length++)
                if (length < 4 && (*text | 0x20) == like[length]) same++;
            if (length == 4 && same == 4) return TRUE;
        } else {
            text++;
        }
    }
    return FALSE;
}

/* 0: understood; what the source has said becomes the expression. */
static INT THISCALL ModelParse(PVOID self, PVOID *expression)
{
    static WCHAR text[1 << 20];
    SOURCE *source = ((PARSER *)self)->Source;
    DWORD length = 0;
    if (((PARSER *)self)->IsAlive != 0x600D) abort();
    while ((text[length] = source->Methods->NextCharacter(source)) != 0) {
        if (length % 7 == 3) {                  /* as the lexer does behind a word */
            source->Methods->PushBack(source, text[length]);
            if (source->Methods->NextCharacter(source) != text[length]) abort();
        }
        length++;
    }
    source->Methods->Reset(source);
    if (length != 0 && source->Methods->NextCharacter(source) != text[0]) abort();
    *expression = NULL;
    if (KnowsNot(text) || text[0] == '[') return 1;
    *expression = ModelCopy(text);
    return *expression == NULL ? 3 : 0;         /* no memory */
}

static WCHAR g_treeText[1 << 20];
static HRESULT THISCALL ModelTreeFromText(PVOID tree, PVOID classes, LPCWSTR text)
{
    if (tree != (PVOID)0x7EE || classes != (PVOID)0xC1A) abort();
    memcpy(g_treeText, text, ((size_t)lstrlenW(text) + 1) * 2);
    return KnowsNot(text) ? WBEM_E_UNPARSABLE : S_OK_;
}
static HRESULT THISCALL ModelTreeFromExpression(PVOID tree, PVOID classes, PVOID expression) { (void)tree; (void)classes; (void)expression; abort(); }

/* A name in an object of wbemess.dll's: here the address of the text. */
static WCHAR *THISCALL ModelCopyName(PVOID name) { return ModelCopy(*(LPCWSTR *)name); }

/* A thread's begin and end, with the queue in ECX. */
static long g_queueThreads;
static void THISCALL ModelThreadBegins(PVOID queue) { if (queue != (PVOID)0x90) abort(); g_queueThreads++; }
static void THISCALL ModelThreadEnds(PVOID queue) { if (queue != (PVOID)0x90) abort(); g_queueThreads--; }

HMODULE GetModuleHandleW(LPCWSTR name) { return ExWmiSameName(name, L"wbemcomn.dll") ? (HMODULE)0xC0 : NULL; }
PVOID   GetProcAddress(HMODULE module, LPCSTR name)
{
    if (module != (HMODULE)0xC0) return NULL;
    if (strcmp(name, "?WbemMemAlloc@CWin32DefaultArena@@SAPAXK@Z") == 0) return (PVOID)ModelAllocate;
    if (strcmp(name, "?WbemMemFree@CWin32DefaultArena@@SAHPAX@Z") == 0) return (PVOID)ModelFree;
    if (strcmp(name, "??1QL_LEVEL_1_RPN_EXPRESSION@@QAE@XZ") == 0) return (PVOID)ModelEndExpression;
    if (strcmp(name, "?CreateLPWSTRCopy@CInternalString@@QBEPAGXZ") == 0) return (PVOID)ModelCopyName;
    return NULL;                                /* moments cannot be compared */
}

/*---------------------------------------------------------------------------
  wbemess.dll's part: the filters.
---------------------------------------------------------------------------*/
typedef PVOID   (THISCALL *MAKE_PARSER_ROUTINE)(PVOID self, SOURCE *source);
typedef void    (THISCALL *END_PARSER_ROUTINE)(PVOID self);
typedef INT     (THISCALL *PARSE_ROUTINE)(PVOID self, PVOID *expression);
typedef HRESULT (THISCALL *TREE_ROUTINE)(PVOID tree, PVOID classes, LPCWSTR text);
typedef HRESULT (THISCALL *COVERING_ROUTINE)(PVOID filter, WCHAR **language, WCHAR **text, BOOL *isExact, PVOID *expression);
typedef HRESULT (*INDICATE_ROUTINE)(PVOID filter, LONG count, WBEM_OBJECT **events);
typedef PVOID   (THISCALL *DESTROY_ROUTINE)(PVOID filter, DWORD flags);

typedef PVOID   (THISCALL *CALL_CONTEXT_ROUTINE)(PVOID filter);
typedef PVOID   (THISCALL *GET_SINK_ROUTINE)(PVOID filter);
typedef HRESULT (THISCALL *GET_READY_ROUTINE)(PVOID filter, LPCWSTR text, PVOID expression);
typedef BOOL    (THISCALL *IS_PERMANENT_ROUTINE)(PVOID filter);

/* A SID is the letter 'S', a user's number and two bytes more. */
#define SID_BYTES               4u

typedef struct {
    PVOID *Table; WCHAR *Text; DWORD Class; PVOID Caller; LPCWSTR Name; BYTE *Maker; BYTE MakersSid[SID_BYTES]; WCHAR OwnName[12];
    LONG OpenQuestions, AnotherNumber;
} FILTER;
#define FILTERS_AT_MOST         200
static FILTER g_filterObjects[FILTERS_AT_MOST];

static HRESULT CoveringQuery(FILTER *filter, DWORD class, WCHAR **language, WCHAR **text, BOOL *isExact, PVOID *expression)
{
    INT wrong = 0;
    if (filter->Class != class) abort();        /* the other class's method */
    *isExact = TRUE;
    *language = ModelCopy(L"WQL");
    *text = ModelCopy(filter->Text);
    if (*language != NULL && *text != NULL && expression != NULL) {
        PARSER parser;
        SOURCE source = { &kSourceMethods, *text, *text };
        ((MAKE_PARSER_ROUTINE)g_slots[MAKE_PARSER])(&parser, &source);
        wrong = ((PARSE_ROUTINE)g_slots[PARSE])(&parser, expression);
        ((END_PARSER_ROUTINE)g_slots[END_PARSER])(&parser);
    }
    if (*language != NULL && *text != NULL && wrong == 0) return S_OK_;
    GiveBlock(*language);
    GiveBlock(*text);
    return wrong == 1 ? WBEM_E_UNPARSABLE : WBEM_E_OUT_OF_MEMORY_;
}
static HRESULT THISCALL CoveringQuery0(PVOID filter, WCHAR **language, WCHAR **text, BOOL *isExact, PVOID *expression) { return CoveringQuery((FILTER *)filter, 0, language, text, isExact, expression); }
static HRESULT THISCALL CoveringQuery1(PVOID filter, WCHAR **language, WCHAR **text, BOOL *isExact, PVOID *expression) { return CoveringQuery((FILTER *)filter, 1, language, text, isExact, expression); }

static PVOID Destroy(FILTER *filter, DWORD class, DWORD flags)
{
    if (filter->Class != class || flags != 1) abort();
    GiveBlock(filter->Text);
    memset(filter, 0, sizeof(*filter));
    return filter;
}
static PVOID THISCALL Destroy0(PVOID filter, DWORD flags) { return Destroy((FILTER *)filter, 0, flags); }
static PVOID THISCALL Destroy1(PVOID filter, DWORD flags) { return Destroy((FILTER *)filter, 1, flags); }

/* What the files beside the module have done with each object since it was told. */
static BYTE g_isTimed[OBJECTS_AT_MOST], g_isSelected[OBJECTS_AT_MOST];
static DWORD PlaceOf(WBEM_OBJECT *object) { return NumberOfObject(object, NULL); }

static char g_told[1 << 16];                    /* what has gone on */
static void AskOnceMore(FILTER *filter);
static FILTER     *g_busyFilter;                /* when the next event goes on to this one ... */
static LONG        g_lateCount;                 /* ... these come, or, without any, a question */
static WBEM_OBJECT *g_lateObjects[OBJECTS_AT_MOST];

/* From here the events go to CEventFilter::Deliver, which looks whether a question is open. */
static HRESULT NonFilterIndicate(PVOID filter, LONG count, WBEM_OBJECT **events)
{
    LONG index;
    BOOL isCopy;
    if (((FILTER *)filter)->Table == NULL || count <= 0) abort();
    if (((FILTER *)filter)->OpenQuestions >= 1) return S_FALSE_;
    for (index = 0; index < count; index++) {
        DWORD place = NumberOfObject(events[index], &isCopy);
        sprintf(g_told + strlen(g_told), "%s%u%s%s%s", g_told[0] != 0 ? "," : "", (unsigned)place, g_isTimed[place] ? "t" : "", g_isSelected[place] ? "s" : "",
                isCopy ? "c" : "");
    }
    if (g_busyFilter == filter) {
        g_busyFilter = NULL;
        if (g_lateCount == 0) AskOnceMore((FILTER *)filter);
        else ((INDICATE_ROUTINE)((FILTER *)filter)->Table[16])(filter, g_lateCount, g_lateObjects);
    }
    return S_OK_;
}
/* Switching a filter on and off, as CEssNamespace::ActivateFilter and DeactivateFilter do. */
static HRESULT g_readySays;
static HRESULT THISCALL ModelGetReady(PVOID filter, LPCWSTR text, PVOID expression)
{
    if (((FILTER *)filter)->Table == NULL || lstrlenW(text) != lstrlenW((LPCWSTR)expression)) abort();
    return g_readySays;
}
static PVOID THISCALL ModelGetSink(PVOID filter) { return ((FILTER *)filter)->Table != NULL ? &((FILTER *)filter)->OwnName : NULL; }
static BOOL  THISCALL ModelIsPermanent(PVOID filter) { return ((FILTER *)filter)->Class == 1; }

static LONG g_filterCount;                      /* what AddRef and Release of a filter have counted */
static ULONG AddRefFilter(PVOID filter) { (void)filter; return (ULONG)++g_filterCount + 1; }
static ULONG ReleaseFilter(PVOID filter) { (void)filter; return (ULONG)--g_filterCount + 1; }
static void Other(void) { abort(); }

/* A table: the usual method in every place but in those of a filter's class. */
static BYTE *g_addRef, *g_release, *g_getSink, *g_getReady, *g_isPermanent;
static BYTE *g_callContext;                     /* of the table that is made next */
static PVOID *PutTable(const void *destroy, const void *covering, const void *ready, const void *indicate, const void *other)
{
    PVOID *table = (PVOID *)g_constantsEnd;
    DWORD place;
    for (place = 0; place < TABLE_PLACES; place++)
        table[place] = (PVOID)(place == 1 ? (const void *)g_addRef : place == 2 ? (const void *)g_release : place == 5 ? destroy : place == 8 ? covering :
                               place == 9 ? (const void *)g_getSink : place == 10 ? (const void *)g_getReady : place == 12 ? (const void *)g_isPermanent :
                               place == 11 ? ready : place == 14 && g_callContext != NULL ? (const void *)g_callContext : place == 16 ? indicate : other);
    g_constantsEnd += TABLE_PLACES * sizeof(PVOID);
    return table;
}

/* GetCallContext, as Windows 2000's compiler has made it: "MOV EAX,[ECX+n]; RET", and
   "XOR EAX,EAX; RET" in a permanent filter's class. */
static BYTE *PutCallContext(BOOL isPermanent)
{
    static const BYTE nothing[] = { 0x33, 0xC0, 0xC3 };
    BYTE *routine = g_codeEnd;
    if (isPermanent) memcpy(routine, nothing, sizeof(nothing));
    else {
        routine[0] = 0x8B;
        routine[1] = 0x81;
        Put32(routine + 2, __builtin_offsetof(FILTER, Caller));
        routine[6] = 0xC3;
    }
    g_codeEnd += ROUTINE_BYTES;
    return routine;
}

/* Where a provider is asked, the maker's SID is taken from a filter:
       CALL [EAX+18h]   MOV EAX,[EAX+n]   TEST EAX,EAX   JE ...   PUSH EAX   CALL [GetLengthSid] */
static void PutQuestion(void)
{
    static const BYTE question[] = { 0xFF, 0x50, 0x18, 0x8B, 0x40, __builtin_offsetof(FILTER, Maker), 0x85, 0xC0, 0x74, 0x07, 0x50, 0xFF, 0x15 };
    memcpy(g_codeEnd, question, sizeof(question));
    PutPointer(g_codeEnd + sizeof(question), g_lengthSlot);
    g_codeEnd += sizeof(question) + 9;
}

/* Where a question begins (CRecord::ActivateIfNeeded) and where it ends (ActualExecNewQuery):
       MOV EAX,table   CALL [EAX+18h]   ADD EAX,n   PUSH EAX   CALL [slot]
   GetEventFilter stands at 18h of the table. `place`: n. */
static FILTER *g_asked;
static PVOID   ModelGetEventFilter(void) { return g_asked; }
static PVOID   g_sinkTable[7] = { NULL, NULL, NULL, NULL, NULL, NULL, (PVOID)ModelGetEventFilter };
static BYTE *PutCounting(PVOID *slot, BYTE place)
{
    BYTE code[] = { 0x83, 0xEC, 0x08, 0xB8, 0, 0, 0, 0, 0xFF, 0x50, 0x18, 0x83, 0xC0, place, 0x50, 0xFF, 0x15, 0, 0, 0, 0, 0x83, 0xC4, 0x0C, 0xC3 };
    BYTE *routine = g_codeEnd;
    PutPointer(code + 4, g_sinkTable);
    PutPointer(code + 17, slot);
    memcpy(routine, code, sizeof(code));
    g_codeEnd += sizeof(code) + 6;
    return routine;
}
static void CountIn(FILTER *filter, DWORD place)
{
    g_asked = filter;
    ((void (*)(void))g_counting[place])();
}
static void AskOnceMore(FILTER *filter) { CountIn(filter, 0); }

/* A constructor puts the table into an object. */
static void PutConstructor(PVOID *table)
{
    g_codeEnd[0] = 0xC7;                        /* MOV DWORD PTR [ESI], table */
    g_codeEnd[1] = 0x06;
    PutPointer(g_codeEnd + 2, table);
    g_codeEnd += 11;                            /* anywhere, not only at multiples of four */
}

static void MakeImage(const char *kind)
{
    BYTE *header, *descriptor, *names;
    BYTE *other, *nothing, *covering[2], *destroy[2], *ready, *indicate;
    DWORD index;
    g_image = (BYTE *)mmap(NULL, IMAGE_BYTES, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_image == MAP_FAILED) abort();
    header = g_image + 0x80;
    g_image[0] = 'M';
    g_image[1] = 'Z';
    Put32(g_image + 0x3C, 0x80);
    memcpy(header, "PE", 2);
    header[6] = 3;                              /* sections */
    header[20] = 0xE0;                          /* the optional header */
    Put32(header + 24 + 104, CONSTANTS_AT);     /* the imports */
    static const struct { DWORD At, Bytes, Kind; } sections[3] = {
        { CODE_AT, CONSTANTS_AT - CODE_AT, 0x60000020 }, { CONSTANTS_AT, 0x1000, 0x40000040 }, { 0x9000, 0x1000, 0xC0000040 } };
    for (index = 0; index < 3; index++) {
        BYTE *section = header + 24 + 0xE0 + 40 * index;
        Put32(section + 8, sections[index].Bytes);
        Put32(section + 12, sections[index].At);
        Put32(section + 36, sections[index].Kind);
    }
    descriptor = g_image + CONSTANTS_AT;        /* three libraries, and the empty one behind them */
    g_slots = (PVOID *)(descriptor + 0x60);
    g_lengthSlot = (PVOID *)(descriptor + 0xC0);
    g_countSlots = (PVOID *)(descriptor + 0xE0);
    names = descriptor + 0x100;
    Put32(descriptor, CONSTANTS_AT + 0x80);
    Put32(descriptor + 12, (DWORD)(names - g_image));
    Put32(descriptor + 16, CONSTANTS_AT + 0x60);
    names += sprintf((char *)names, "WBEMCOMN.dll") + 1;
    Put32(descriptor + 20, CONSTANTS_AT + 0xB0);
    Put32(descriptor + 32, (DWORD)(names - g_image));
    Put32(descriptor + 36, CONSTANTS_AT + 0xC0);
    names += sprintf((char *)names, "ADVAPI32.dll") + 1;
    Put32(descriptor + 0xB0, (DWORD)(names - g_image));
    names += 2 + sprintf((char *)names + 2, "GetLengthSid") + 1;
    *g_lengthSlot = (PVOID)GetLengthSid;
    Put32(descriptor + 40, CONSTANTS_AT + 0xD0);
    Put32(descriptor + 52, (DWORD)(names - g_image));
    Put32(descriptor + 56, CONSTANTS_AT + 0xE0);
    names += sprintf((char *)names, "KERNEL32.dll") + 1;
    Put32(descriptor + 0xD0, (DWORD)(names - g_image));
    names += 2 + sprintf((char *)names + 2, "InterlockedIncrement") + 1;
    Put32(descriptor + 0xD4, (DWORD)(names - g_image));
    names += 2 + sprintf((char *)names + 2, "InterlockedDecrement") + 1;
    g_countSlots[0] = g_firstCountSlots[0] = (PVOID)InterlockedIncrement;
    g_countSlots[1] = g_firstCountSlots[1] = (PVOID)InterlockedDecrement;
    static const void *const routines[IMPORTS] = { ModelMakeParser, ModelEndParser, ModelParse, ModelTreeFromExpression, ModelTreeFromText,
                                                   ModelThreadBegins, ModelThreadEnds };
    g_codeEnd = g_image + CODE_AT + 3;
    for (index = 0; index < IMPORTS; index++) {
        Put32(descriptor + 0x80 + 4 * index, (DWORD)(names - g_image));
        names += 2 + sprintf((char *)names + 2, "%s", kImportNames[index]) + 1;
        g_slots[index] = (PVOID)routines[index];
        g_thunks[index] = g_codeEnd;
        g_codeEnd[0] = 0xFF;
        g_codeEnd[1] = 0x25;
        PutPointer(g_codeEnd + 2, &g_slots[index]);
        g_codeEnd += 6;
    }
    g_constantsEnd = g_image + CONSTANTS_AT + 0x800;
    g_addRef = PutRoutine(AddRefFilter, IMPORTS, 0);
    g_release = PutRoutine(ReleaseFilter, IMPORTS, 0);
    g_getSink = PutRoutine(ModelGetSink, IMPORTS, 0);
    g_getReady = PutRoutine(ModelGetReady, IMPORTS, 0);
    g_isPermanent = PutRoutine(ModelIsPermanent, IMPORTS, 0);
    PutQuestion();
    if (strcmp(kind, "uncounted") != 0) {
        g_counting[0] = PutCounting(&g_countSlots[0], __builtin_offsetof(FILTER, OpenQuestions));
        g_counting[1] = PutCounting(&g_countSlots[1], strcmp(kind, "apart") == 0 ? __builtin_offsetof(FILTER, AnotherNumber) : __builtin_offsetof(FILTER, OpenQuestions));
    }
    if (strcmp(kind, "twice") == 0) PutCounting(&g_countSlots[0], __builtin_offsetof(FILTER, OpenQuestions));
    other = PutRoutine(Other, IMPORTS, 0);
    nothing = PutRoutine(Other, TREE_FROM_TEXT, 0x20);
    covering[0] = PutRoutine(CoveringQuery0, PARSE, 0xF9);
    covering[1] = PutRoutine(CoveringQuery1, PARSE, 0x70);
    destroy[0] = PutRoutine(Destroy0, IMPORTS, 0);
    destroy[1] = PutRoutine(Destroy1, IMPORTS, 0);
    ready = PutRoutine(Other, TREE_FROM_EXPRESSION, 0x16C);
    indicate = PutRoutine(NonFilterIndicate, IMPORTS, 0);
    PutConstructor(PutTable(other, other, other, other, other));
    PutConstructor(PutTable(destroy[0], nothing, ready, indicate, other));      /* their base class: no query of its own */
    g_constantsEnd += 4;
    PutTable(destroy[0], covering[0], ready, other, other);                     /* the ends of two others: nobody has it */
    g_callContext = strcmp(kind, "other") == 0 ? other : PutCallContext(FALSE);
    g_tables[0] = PutTable(destroy[0], covering[0], ready, indicate, other);
    PutConstructor(g_tables[0]);
    g_constantsEnd += 8;
    g_callContext = PutCallContext(TRUE);
    g_tables[1] = PutTable(destroy[1], covering[1], ready, indicate, other);
    if (strcmp(kind, "one") != 0) PutConstructor(g_tables[1]);
    g_tables[2] = PutTable(destroy[1], covering[1], ready, indicate, other);
    if (strcmp(kind, "three") == 0) PutConstructor(g_tables[2]);
    for (index = 0; index < 3; index++) memcpy(g_firstTables[index], g_tables[index], sizeof(g_firstTables[index]));
    memcpy(g_firstSlots, g_slots, sizeof(g_firstSlots));
    if (mprotect(g_image, CONSTANTS_AT, PROT_READ | PROT_EXEC) != 0 || mprotect(g_image + CONSTANTS_AT, 0x1000, PROT_READ) != 0) abort();
    g_isLocked = strcmp(kind, "locked") == 0;
}

static void CountChanges(void)
{
    DWORD index, place, places = 0, imports = 0;
    for (index = 0; index < 3; index++) for (place = 0; place < TABLE_PLACES; place++) places += g_tables[index][place] != g_firstTables[index][place];
    for (index = 0; index < IMPORTS; index++) imports += g_slots[index] != g_firstSlots[index];
    printf("%u\t%u\t%d\n", (unsigned)places, (unsigned)imports, (g_countSlots[0] != g_firstCountSlots[0]) + (g_countSlots[1] != g_firstCountSlots[1]));
}

/*---------------------------------------------------------------------------
  The files beside the module.
---------------------------------------------------------------------------*/
static long g_locks;                            /* how often the module's lock is held */

/* LocalAlloc'ed memory, apart from the blocks of WMI's and the module's own. */
static PVOID LocalBlock(size_t bytes)
{
    PVOID block = TakeBlock(bytes);
    if (block != NULL) memset(block, 0, bytes);
    return block;
}
HANDLE LocalFree(HANDLE memory) { GiveBlock(memory); return NULL; }

static WCHAR g_farTexts[FILTERS_AT_MOST][400];  /* empty: the filter does not listen in another namespace */
static BOOL  g_isPrepared[2];

void ExwbemPrepareFarEvents(void) { g_isPrepared[0] = TRUE; }
void ExwbemPrepareEventTime(void) { g_isPrepared[1] = TRUE; }

HRESULT ExwbemListenFar(PVOID filter, LPCWSTR text, PVOID maker)
{
    DWORD begin, length, query, before = 0, place = (DWORD)((FILTER *)filter - g_filterObjects);
    PVOID memory;
    if (!g_isPrepared[0]) abort();
    ExwbemSplitAccess(text, &begin, &length, &before);
    if (!ExwbemSplitFarQuery(text + before, &begin, &length, &query)) return S_FALSE_;
    memory = TakeBlock(1);                      /* the real one needs some, too */
    if (memory == NULL) return WBEM_E_OUT_OF_MEMORY_;
    GiveBlock(memory);
    if ((maker == NULL) != (((FILTER *)filter)->Maker == NULL) || (maker != NULL && !EqualSid(maker, ((FILTER *)filter)->Maker))) abort();
    memcpy(g_farTexts[place], text, ((size_t)lstrlenW(text) + 1) * 2);
    return S_OK_;
}
void ExwbemForgetFarFilter(PVOID filter) { g_farTexts[(FILTER *)filter - g_filterObjects][0] = 0; }

WBEM_OBJECT *ExwbemTimeEvent(PVOID filter, WBEM_OBJECT *event)
{
    if (!g_isPrepared[1] || ((FILTER *)filter)->Table == NULL) abort();
    g_isTimed[PlaceOf(event)] = TRUE;
    event->Methods->AddRef(event);
    return event;
}

/* Whose events a filter takes: a descriptor is a bit for each user in a block of its own. */
static DWORD g_sender;

HRESULT ExwbemReadAccess(LPCWSTR text, PVOID *access)
{
    DWORD *users = (DWORD *)LocalBlock(sizeof(*users));
    *access = NULL;
    if (users == NULL) return WBEM_E_OUT_OF_MEMORY_;
    for (; *text >= 'a' && *text <= 'z'; text++) *users |= 1u << (*text - 'a' + 1);
    if (*text == 0) *access = users; else LocalFree(users);
    return *text == 0 ? S_OK_ : S_FALSE_;
}
BOOL ExwbemMaySend(PVOID access) { return g_sender == 0 || (*(const DWORD *)access >> g_sender & 1) != 0; }

/* Who may get an object, and whose identities have been asked for. An identity is the user's
   number and one more, so that none is NULL. */
static DWORD g_mayGet[OBJECTS_AT_MOST];         /* 0: nobody has said so, everybody may */
static long  g_identitiesAsked, g_identitiesHeld;
#define IDENTITY(user)          ((HANDLE)(ULONG_PTR)((user) + 1))

/* A call: the user's number, and above that the filter's, so that each has its own. */
#define CALL_OF(filter, user)   ((PVOID)(ULONG_PTR)((user) == 0 ? 0 : (user) | (DWORD)((filter) - g_filterObjects + 1) << 8))
#define USER_OF_CALL(call)      ((DWORD)(ULONG_PTR)(call) & 0xFFu)

static HANDLE IdentityOfUser(DWORD user)
{
    if (user == 31) return NULL;                                        /* that cannot be found out */
    g_identitiesAsked++;
    g_identitiesHeld++;
    return IDENTITY(user);
}
HANDLE ExwbemIdentityOfCall(PVOID callContext) { return IdentityOfUser(USER_OF_CALL(callContext)); }
HANDLE ExwbemIdentityOfMaker(PVOID maker)
{
    if (g_locks != 0) abort();                                          /* it can take a while */
    return IdentityOfUser(((BYTE *)maker)[1]);
}
BOOL ExwbemIsCallOfSystem(PVOID callContext) { return callContext == NULL; }
BOOL CloseHandle(HANDLE handle) { if (handle == NULL) abort(); g_identitiesHeld--; return TRUE; }

/* SIDs. */
BOOL  IsValidSid(PVOID sid) { return *(BYTE *)sid == 'S'; }
DWORD GetLengthSid(PVOID sid) { if (!IsValidSid(sid)) abort(); return SID_BYTES; }
BOOL  EqualSid(PVOID one, PVOID other) { return memcmp(one, other, SID_BYTES) == 0; }
HANDLE LocalAlloc(UINT flags, SIZE_T bytes) { (void)flags; return LocalBlock(bytes); }

static void MakeSid(BYTE *sid, DWORD user)
{
    sid[0] = 'S';
    sid[1] = (BYTE)user;
    sid[2] = sid[3] = 7;
}

/* "S-7", which is no name for anybody else. */
BOOL ConvertStringSidToSidW(LPCWSTR text, PVOID *sid)
{
    DWORD user = 0;
    *sid = NULL;
    if (text[0] != 'S' || text[1] != '-') return FALSE;
    for (text += 2; *text >= '0' && *text <= '9'; text++) user = user * 10 + (DWORD)(*text - '0');
    if (*text != 0 || user > 31) return FALSE;
    *sid = LocalBlock(SID_BYTES);
    if (*sid != NULL) MakeSid((BYTE *)*sid, user);
    return *sid != NULL;
}

/* The call the thread works for: whose query is looked at outside of the event system. */
static DWORD g_callingUser;                     /* 0: there is no call */
static ULONG ReleaseCall(COM_UNKNOWN *self) { (void)self; return 1; }
static const COM_UNKNOWN_METHODS kCallMethods = { NULL, NULL, ReleaseCall };
static COM_UNKNOWN g_call = { &kCallMethods };
HRESULT CoGetCallContext(const EXWMI_GUID *interfaceId, PVOID *object)
{
    (void)interfaceId;
    *object = g_callingUser != 0 ? &g_call : NULL;
    return g_callingUser != 0 ? S_OK_ : (HRESULT)0x80010117L;           /* RPC_E_CALL_COMPLETE */
}

DWORD GetTickCount(void) { return 100000; }
DWORD GetCurrentThreadId(void) { return 4711; }

/* What is told: exwbem_selfevents.c. */
struct _SELF_EVENT { SELF_EVENT *Next; const void *Of; char Text[4000]; };
static SELF_EVENT *g_events, **g_eventsEnd = &g_events;
static BOOL g_nobodyListens;

SELF_EVENT *ExwbemBeginEvent(LPCWSTR className)
{
    SELF_EVENT *event = g_nobodyListens ? NULL : (SELF_EVENT *)TakeBlock(sizeof(*event));
    size_t at = 0;
    if (g_locks != 0) abort();
    if (event == NULL) return NULL;
    memset(event, 0, sizeof(*event));
    for (; className[at] != 0; at++) event->Text[at] = (char)className[at];
    return event;
}
void ExwbemPutText(SELF_EVENT *event, LPCWSTR property, LPCWSTR text)
{
    char *at;
    if (event == NULL || text == NULL) return;
    at = event->Text + strlen(event->Text);
    *at++ = ' ';
    while (*property != 0) *at++ = (char)*property++;
    *at++ = '=';
    for (; *text != 0; text++) at += sprintf(at, "%04x", *text);
    *at = 0;
}
void ExwbemPutNamespace(SELF_EVENT *event, LPCWSTR namespaceName) { ExwbemPutText(event, L"Namespace", namespaceName); }
void ExwbemPutNumber(SELF_EVENT *event, LPCWSTR property, DWORD number)
{
    char *at;
    if (event == NULL) return;
    at = event->Text + strlen(event->Text);
    *at++ = ' ';
    while (*property != 0) *at++ = (char)*property++;
    sprintf(at, "=%u", (unsigned)number);
}
void ExwbemGiveEvent(SELF_EVENT *event)
{
    if (event == NULL) return;
    *g_eventsEnd = event;
    g_eventsEnd = &event->Next;
}
void ExwbemGiveUncertainEvent(SELF_EVENT *event, const void *of)
{
    if (event == NULL) return;
    event->Of = of;
    ExwbemGiveEvent(event);
}
void ExwbemSettleEvent(const void *of, BOOL hasHappened)
{
    SELF_EVENT **place, *event;
    for (place = &g_events; (event = *place) != NULL; ) {
        if (event->Of != of) place = &event->Next;
        else if (hasHappened) event->Of = NULL;
        else {
            *place = event->Next;
            GiveBlock(event);
        }
    }
    g_eventsEnd = place;
}

/* Who listens: exwbem_subsystem.c. */
typedef struct { WBEM_OBJECT_SINK Sink; LONG References; } LISTENER_SINK;
static ULONG AddRefSink(WBEM_OBJECT_SINK *self) { return (ULONG)++((LISTENER_SINK *)self)->References; }
static ULONG ReleaseSink(WBEM_OBJECT_SINK *self) { return (ULONG)--((LISTENER_SINK *)self)->References; }
static const WBEM_OBJECT_SINK_METHODS kListenerMethods = { NULL, AddRefSink, ReleaseSink, NULL, NULL };
static LISTENER_SINK g_listeners[10];
static DWORD g_ended;                           /* a bit for each whose listening has been ended */

void ExwbemEndListening(WBEM_OBJECT_SINK *sink)
{
    if (g_locks != 0) abort();
    g_ended |= 1u << ((LISTENER_SINK *)sink - g_listeners);
    sink->Methods->Release(sink);
}

BOOL ExwbemIsProtected(WBEM_OBJECT *event, WMI_VALUE *descriptor)
{
    descriptor->Kind = VT_I4_;
    descriptor->Number = (LONG)g_mayGet[PlaceOf(event)];
    return descriptor->Number != 0;
}
BOOL ExwbemIsAllowed(const WMI_VALUE *descriptor, HANDLE identity)
{
    if (descriptor->Kind != VT_I4_ || g_locks != 0) abort();
    return identity != NULL && ((DWORD)descriptor->Number >> ((ULONG_PTR)identity - 1) & 1) != 0;
}

WBEM_OBJECT *SelectAsked(const LIKE_QUERY *query, WBEM_OBJECT *object)
{
    if (query->Asked != NULL && (query->Added != NULL || query->HasAll)) g_isSelected[PlaceOf(object)] = TRUE;
    object->Methods->AddRef(object);
    return object;
}

/*---------------------------------------------------------------------------
  What the module and core/excore.c call besides.
---------------------------------------------------------------------------*/
#define FIRST_SLOT              7u
static PVOID g_threadsValues[4];                /* of the slots there are */
static DWORD g_slotCount;
DWORD TlsAlloc(void) { if (g_slotCount == 4) abort(); return FIRST_SLOT + g_slotCount++; }
BOOL  TlsSetValue(DWORD slot, PVOID value) { if (slot < FIRST_SLOT || slot >= FIRST_SLOT + g_slotCount) abort(); g_threadsValues[slot - FIRST_SLOT] = value; return TRUE; }
PVOID TlsGetValue(DWORD slot) { if (slot < FIRST_SLOT || slot >= FIRST_SLOT + g_slotCount) abort(); return g_threadsValues[slot - FIRST_SLOT]; }

void ExwbemPrepareEventSystem(HMODULE module);
HMODULE g_module = (HMODULE)0x5C78;

void InitializeCriticalSection(PVOID section) { memset(section, 0, 24); }
void EnterCriticalSection(PVOID section) { (void)section; if (++g_locks > 1) abort(); }
void LeaveCriticalSection(PVOID section) { (void)section; if (--g_locks < 0) abort(); }
LONG InterlockedExchange(LONG volatile *value, LONG newValue) { LONG before = *value; *value = newValue; return before; }

/* The image's constants: only what is asked for can be written, and only until it is taken back. */
BOOL VirtualProtect(PVOID address, SIZE_T bytes, DWORD protection, PDWORD before)
{
    static DWORD now = 2;                       /* PAGE_READONLY */
    BYTE *page = (BYTE *)((ULONG_PTR)address & ~(ULONG_PTR)0xFFF);
    if (g_isLocked || page != g_image + CONSTANTS_AT || bytes != sizeof(PVOID)) return FALSE;
    *before = now;
    now = protection;
    return mprotect(page, 0x1000, protection == 4 ? PROT_READ | PROT_WRITE : PROT_READ) == 0;
}

INT  WideCharToMultiByte(DWORD codePage, DWORD flags, LPCWSTR text, INT length, LPSTR bytes, INT room, LPCSTR unknown, BOOL *isUnknownUsed)
{ (void)codePage; (void)flags; (void)text; (void)length; (void)bytes; (void)room; (void)unknown; (void)isUnknownUsed; return 0; }
INT  MultiByteToWideChar(UINT codePage, DWORD flags, LPCSTR bytes, INT length, LPWSTR text, INT room)
{ (void)codePage; (void)flags; (void)bytes; (void)length; (void)text; (void)room; return 0; }
void SetLastError(DWORD error) { (void)error; }
HMODULE GetModuleHandleA(LPCSTR name) { (void)name; return NULL; }
HMODULE LoadLibraryA(LPCSTR name) { (void)name; return NULL; }
LPCWSTR HostProcessImagePath(DWORD *length) { *length = 0; return NULL; }
/* This program has one thread: nobody else can hold a lock of ExCore's. */
BOOL SwitchToThread(void) { abort(); }
void Sleep(DWORD milliseconds) { (void)milliseconds; abort(); }

/*---------------------------------------------------------------------------
  The commands.
---------------------------------------------------------------------------*/

/* GetCoveringQuery as the event system calls it; the texts are the caller's. */
static HRESULT AskFilter(FILTER *filter, WCHAR **text, WCHAR **read)
{
    WCHAR *language = NULL;
    BOOL isExact = FALSE;
    HRESULT result = ((COVERING_ROUTINE)filter->Table[8])(filter, &language, text, &isExact, (PVOID *)read);
    if (EXWMI_FAILED(result)) return result;
    if (!isExact || lstrlenW(language) != 3) abort();
    GiveBlock(language);
    return result;
}

static LONG ReadObjects(char *numbers, WBEM_OBJECT **objects)
{
    LONG count = 0;
    char *word;
    for (word = strtok(numbers, ","); word != NULL; word = strtok(NULL, ",")) objects[count++] = (WBEM_OBJECT *)&g_objects[atoi(word)];
    return count;
}

/* CEssNamespace::ActivateFilter, but for the providers, which are asked later (SAYS). */
static const char *SwitchOn(FILTER *filter, const char *how)
{
    WCHAR *text = NULL, *read = NULL;
    HRESULT result = AskFilter(filter, &text, &read);
    BOOL isFine = !EXWMI_FAILED(result);
    if (isFine) {
        g_readySays = strcmp(how, "unready") == 0 ? WBEM_E_UNPARSABLE : S_OK_;
        isFine = !EXWMI_FAILED(((GET_READY_ROUTINE)filter->Table[10])(filter, text, read));
        if (((GET_SINK_ROUTINE)filter->Table[9])(filter) != (PVOID)&filter->OwnName) abort();
        isFine = isFine && strcmp(how, "unpolled") != 0;
        GiveBlock(text);
        GiveBlock(read);
    }
    if (!isFine && ((IS_PERMANENT_ROUTINE)filter->Table[12])(filter) != (filter->Class == 1)) abort();
    return isFine ? "ok" : EXWMI_FAILED(result) ? result == WBEM_E_UNPARSABLE ? "refused" : "memory" : how;
}

/* CRecord::ActualExecNewQuery, and exwbem_admission.c. */
static void Ask(FILTER *filter, HRESULT answer, BOOL isLater)
{
    BYTE sid[SID_BYTES_AT_MOST];
    WCHAR *text = NULL;
    PVOID maker = filter->Class == 1 ? filter->Maker : NULL, call = NULL, asked = NULL;
    LONG sidBytes = maker != NULL ? (LONG)SID_BYTES : 0;
    if (EXWMI_FAILED(AskFilter(filter, &text, NULL))) {
        puts("memory");
        return;
    }
    if (sidBytes == 0) {
        call = ((CALL_CONTEXT_ROUTINE)filter->Table[14])(filter);
        asked = ExwbemFilterInQuestion();
        if (ExwbemFilterInQuestion() != NULL) abort();                  /* only once */
        sidBytes = ExwbemMakerOf(asked, sid);
        if (sidBytes != 0) maker = sid;
    }
    ExwbemNoteAdmission(text, call, maker, answer);
    if (EXWMI_FAILED(answer) && isLater && asked != NULL) ExwbemRefuseListener(asked, answer);
    GiveBlock(text);
    printf("%s\t%ld\n", asked == filter ? "yes" : asked == NULL ? "no" : "another one", (long)sidBytes);
}

/* The query taken apart outside of GetCoveringQuery. */
static HRESULT CheckFilter(const FILTER *filter, WCHAR **read)
{
    PARSER parser;
    SOURCE source = { &kSourceMethods, filter->Text, filter->Text };
    INT wrong;
    ((MAKE_PARSER_ROUTINE)g_slots[MAKE_PARSER])(&parser, &source);
    wrong = ((PARSE_ROUTINE)g_slots[PARSE])(&parser, (PVOID *)read);
    ((END_PARSER_ROUTINE)g_slots[END_PARSER])(&parser);
    return wrong == 0 ? S_OK_ : wrong == 1 ? WBEM_E_UNPARSABLE : WBEM_E_OUT_OF_MEMORY_;
}

static void TellAnew(void)
{
    memset(g_isTimed, 0, sizeof(g_isTimed));
    memset(g_isSelected, 0, sizeof(g_isSelected));
    g_told[0] = 0;
}

/* The events in a block exactly as large as they are. */
static HRESULT Tell(FILTER *filter, LONG count, WBEM_OBJECT **objects)
{
    WBEM_OBJECT **own = (WBEM_OBJECT **)malloc((size_t)count * sizeof(*own));
    HRESULT result;
    memcpy(own, objects, (size_t)count * sizeof(*own));
    TellAnew();
    result = ((INDICATE_ROUTINE)filter->Table[16])(filter, count, own);
    free(own);
    return result;
}

/* ... which come while a provider is being asked. */
static void TellKept(FILTER *filter, LONG count, WBEM_OBJECT **objects)
{
    CountIn(filter, 0);
    Tell(filter, count, objects);
    if (g_told[0] != 0) abort();
    CountIn(filter, 1);
}

static void PrintAnswer(HRESULT result, WCHAR *text, WCHAR *read)
{
    if (EXWMI_FAILED(result)) {
        puts(result == WBEM_E_UNPARSABLE ? "refused" : result == WBEM_E_OUT_OF_MEMORY_ ? "memory" : "?");
        return;
    }
    PrintHex(text);
    putchar('\t');
    if (read != NULL) PrintHex(read); else putchar('-');
    putchar('\n');
    GiveBlock(text);
    GiveBlock(read);
}

/* Whether each of `some` is among `all`, both in the same order. */
static BOOL AreAmong(const char *some, const char *all)
{
    while (*some != 0) {
        size_t length = strcspn(some, ","), other;
        while ((other = strcspn(all, ",")) != length || strncmp(some, all, length) != 0) {
            all += other;
            if (*all++ == 0) return FALSE;
        }
        some += length + (some[length] == ',');
    }
    return TRUE;
}

/* Everything once for each request for memory, which fails. An event may get lost then, but
   none goes on that is not meant, and nothing is left behind. */
static void TryWithoutMemory(FILTER *filter, char *numbers, BOOL areKept)
{
    WBEM_OBJECT *objects[OBJECTS_AT_MOST];
    LONG count = ReadObjects(numbers, objects);
    char right[sizeof(g_told)];
    WCHAR *text = NULL, *read = NULL;
    long at, before;
    AskFilter(filter, &text, &read);
    GiveBlock(text);
    GiveBlock(read);
    if (areKept) TellKept(filter, count, objects); else Tell(filter, count, objects);
    strcpy(right, g_told);
    before = g_blocks;
    for (at = 1; ; at++) {
        HRESULT asked;
        BOOL hasFailed;
        text = read = NULL;
        g_failAt = at;
        asked = AskFilter(filter, &text, &read);
        if (!EXWMI_FAILED(asked) && areKept) TellKept(filter, count, objects);
        else if (!EXWMI_FAILED(asked)) Tell(filter, count, objects);
        hasFailed = g_failAt == 0;
        g_failAt = 0;
        if (!EXWMI_FAILED(asked)) {
            GiveBlock(text);
            GiveBlock(read);
        }
        if (!hasFailed || (!EXWMI_FAILED(asked) && !AreAmong(g_told, right))) break;
        if (g_parsers != 0) break;
        /* As it was again: the filter keeps one query. */
        if (EXWMI_FAILED(AskFilter(filter, &text, &read))) break;
        GiveBlock(text);
        GiveBlock(read);
        if (g_blocks != before) break;
    }
    if (g_failAt == 0 && g_blocks == before && strcmp(g_told, right) == 0) printf("%ld\n", at - 1);
    else puts("wrong");
}

static LISTENING_PLACE g_place;
static WCHAR g_placeName[200];
static LPCWSTR lstrcpyW_(WCHAR *to, LPCWSTR from)
{
    memcpy(to, from, ((size_t)lstrlenW(from) + 1) * 2);
    return to;
}

static void PrintEvents(void)
{
    SELF_EVENT *event;
    BOOL isFirst = TRUE;
    DWORD sink;
    for (sink = 0; sink < 10; sink++) {
        if ((g_ended >> sink & 1) != 0) printf("%sended:%u", isFirst ? "" : "\t", (unsigned)sink);
        if ((g_ended >> sink & 1) != 0) isFirst = FALSE;
        if (g_listeners[sink].References != 0) abort();
    }
    g_ended = 0;
    while ((event = g_events) != NULL) {
        g_events = event->Next;
        printf("%s%s%s", isFirst ? "" : "\t", event->Of != NULL ? "?" : "", event->Text);
        isFirst = FALSE;
        GiveBlock(event);
    }
    g_eventsEnd = &g_events;
    puts(isFirst ? "none" : "");
}

int main(void)
{
    static char line[1 << 22];
    setvbuf(stdout, NULL, _IOLBF, 0);
    while (fgets(line, sizeof(line), stdin) != NULL) {
        char *rest = strchr(line, '\t'), *more;
        FILTER *filter = NULL;
        line[strcspn(line, "\n")] = 0;
        if (rest != NULL) *rest++ = 0;
        more = rest != NULL ? strchr(rest, '\t') : NULL;
        if (more != NULL) *more++ = 0;
        if (rest != NULL && atoi(rest) < FILTERS_AT_MOST) filter = &g_filterObjects[atoi(rest)];
        if (strcmp(line, "OBJECT") == 0) {
            more[-1] = '\t';
            DefineObject(rest);
        } else if (strcmp(line, "LOAD") == 0) {
            MakeImage(rest);
            ExwbemPrepareEventSystem((HMODULE)g_image);
            ExwbemPrepareEventSystem((HMODULE)g_image);     /* the class is asked for once more */
            CountChanges();
        } else if (strcmp(line, "FILTER") == 0) {
            DWORD digit;
            filter->Class = (DWORD)atoi(more);
            filter->Table = g_tables[filter->Class];
            filter->Text = ModelCopy(FromHex(strchr(more, '\t') + 1));
            for (digit = 0; digit < 3; digit++) filter->OwnName[digit] = (WCHAR)('0' + atoi(rest) / (digit == 0 ? 100 : digit == 1 ? 10 : 1) % 10);
            filter->Name = filter->OwnName;
            puts("ok");
        } else if (strcmp(line, "CALLER") == 0) {
            DWORD user = (DWORD)strtoul(more, NULL, 10);
            if (filter->Class == 0) filter->Caller = CALL_OF(filter, user);
            else if (user != 0) {
                MakeSid(filter->MakersSid, user);
                filter->Maker = filter->MakersSid;
            }
            puts("ok");
        } else if (strcmp(line, "ENTER") == 0) {
            DWORD sink = (DWORD)atoi(more);
            g_place.NamespaceName = lstrcpyW_(g_placeName, FromHex(rest));
            g_listeners[sink].Sink.Methods = &kListenerMethods;
            g_place.Sink = sink != 0 ? &g_listeners[sink].Sink : NULL;
            g_place.Filter = NULL;
            ExwbemEnterPlace(&g_place);
            puts("ok");
        } else if (strcmp(line, "LEAVE") == 0) {
            ExwbemLeavePlace(&g_place, atoi(rest) != 0);
            puts("ok");
        } else if (strcmp(line, "ON") == 0) {
            puts(SwitchOn(filter, more));
        } else if (strcmp(line, "OFF") == 0) {
            ((GET_SINK_ROUTINE)filter->Table[9])(filter);
            puts("ok");
        } else if (strcmp(line, "SAYS") == 0) {
            Ask(filter, (HRESULT)strtoul(more, NULL, 16), strstr(more, "later") != NULL);
        } else if (strcmp(line, "UNASKED") == 0) {
            WCHAR *text = NULL;
            if (!EXWMI_FAILED(AskFilter(filter, &text, NULL))) ExwbemNoteUnaskedProvider(text);
            GiveBlock(text);
            puts("ok");
        } else if (strcmp(line, "EVENTS") == 0) {
            PrintEvents();
        } else if (strcmp(line, "QUERY-OF") == 0) {
            BSTR namespaceName, query;
            if (!ExwbemQueryOfSink(&g_listeners[atoi(rest)].Sink, &namespaceName, &query)) puts("no");
            else {
                PrintHex(namespaceName);
                putchar('\t');
                PrintHex(query);
                putchar('\n');
            }
            SysFreeString(namespaceName);
            SysFreeString(query);
        } else if (strcmp(line, "THREAD") == 0) {
            DWORD place = atoi(rest) != 0 ? THREAD_BEGINS : THREAD_ENDS;
            long before = g_queueThreads;
            ((void (THISCALL *)(PVOID))g_slots[place])((PVOID)0x90);
            puts(g_queueThreads - before == (atoi(rest) != 0 ? 1 : -1) ? "ok" : "?");
        } else if (strcmp(line, "FOR-SUBSCRIPTION") == 0) {
            LPWSTR own = CopyText(FromHex(more));
            g_callingUser = (DWORD)atoi(rest);
            puts(ExwbemIsForSubscription(own) ? "yes" : "no");
            g_callingUser = 0;
            free(own);
        } else if (strcmp(line, "PROTECT") == 0) {
            long users = strtol(more, NULL, 10);
            g_mayGet[atoi(rest)] = users < 0 ? 0 : (DWORD)users | 0x80000000u;     /* a list with nobody in it is one */
            puts("ok");
        } else if (strcmp(line, "SENDER") == 0) {
            g_sender = (DWORD)atoi(rest);
            puts("ok");
        } else if (strcmp(line, "IDENTITIES") == 0) {
            printf("%ld\t%ld\n", g_identitiesAsked, g_identitiesHeld);
        } else if (strcmp(line, "READY") == 0 || strcmp(line, "TEXT") == 0) {
            WCHAR *text = NULL, *read = NULL;
            HRESULT result = AskFilter(filter, &text, line[0] == 'R' ? &read : NULL);
            PrintAnswer(result, text, read);
        } else if (strcmp(line, "CHECK") == 0) {
            WCHAR *read = NULL;
            HRESULT result = CheckFilter(filter, &read);
            if (EXWMI_FAILED(result)) puts(result == WBEM_E_UNPARSABLE ? "refused" : "memory"); else { PrintHex(read); putchar('\n'); GiveBlock(read); }
        } else if (strcmp(line, "FAR") == 0) {
            LPCWSTR text = g_farTexts[filter - g_filterObjects];
            if (text[0] == 0) puts("no"); else { PrintHex(text); putchar('\n'); }
        } else if (strcmp(line, "GIVE") == 0) {         /* from exwbem_farevents.c: past the module */
            WBEM_OBJECT *objects[OBJECTS_AT_MOST];
            LONG count = ReadObjects(more, objects);
            TellAnew();
            if (!ExwbemHoldFilter(filter) || EXWMI_FAILED(ExwbemGiveToFilter(filter, count, objects))) abort();
            ExwbemLetFilterGo(filter);
            puts(g_filterCount == 0 ? g_told : "held");
        } else if (strcmp(line, "TELL") == 0) {
            WBEM_OBJECT *objects[OBJECTS_AT_MOST];
            LONG count = ReadObjects(more, objects);
            HRESULT result = Tell(filter, count, objects);
            puts(EXWMI_FAILED(result) ? "memory" : g_told[0] != 0 ? g_told : "none");
        } else if (strcmp(line, "END") == 0) {
            ((DESTROY_ROUTINE)filter->Table[5])(filter, 1);
            puts("ok");
        } else if (strcmp(line, "TREE") == 0) {
            LPWSTR own = CopyText(FromHex(rest));
            HRESULT result = ((TREE_ROUTINE)g_slots[TREE_FROM_TEXT])((PVOID)0x7EE, (PVOID)0xC1A, own);
            free(own);
            if (EXWMI_FAILED(result)) puts("refused"); else { PrintHex(g_treeText); putchar('\n'); }
        } else if (strcmp(line, "WITHOUT-MEMORY") == 0) {
            TryWithoutMemory(filter, more, FALSE);
        } else if (strcmp(line, "KEPT-WITHOUT-MEMORY") == 0) {
            TryWithoutMemory(filter, more, TRUE);
        } else if (strcmp(line, "ASK") == 0) {
            CountIn(filter, 0);
            puts("ok");
        } else if (strcmp(line, "ANSWER") == 0) {
            TellAnew();
            CountIn(filter, 1);
            puts(g_told[0] != 0 ? g_told : "none");
        } else if (strcmp(line, "TAKE-BACK") == 0) {    /* CRecord::DeliverProviderRequest: another place */
            ((LONG (*)(LONG volatile *))g_countSlots[0])(&filter->OpenQuestions);
            puts("ok");
        } else if (strcmp(line, "WHILE") == 0) {
            char *late = strchr(more, '\t');
            g_busyFilter = filter;
            g_lateCount = strncmp(more, "events", 6) == 0 ? ReadObjects(late + 1, g_lateObjects) : 0;
            puts("ok");
        } else if (strcmp(line, "BLOCKS") == 0) {
            printf("%ld\n", g_blocks);
        } else {
            puts("?");
        }
    }
    return 0;
}
