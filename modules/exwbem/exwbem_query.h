/*===========================================================================
  exwbem_query.h -- a query with Windows XP's LIKE, as four source files share it:
                      exwbem_query.c       reads it and makes the one the service gets
                      exwbem_condition.c   decides whether an object meets it
                      exwbem_select.c      takes away what the program has not asked for
                      exwbem_answers.c     the program's enumerators and sinks for it
===========================================================================*/
#ifndef EXWBEM_QUERY_H
#define EXWBEM_QUERY_H

#include "exwbem.h"

/* The language in which numbers are read and written: they have a point in every query. */
#define NUMBERS_IN_ENGLISH              0x0409u

/* "TargetInstance.Name": its words one behind the other, each with a NUL. */
typedef struct { DWORD Count; const WCHAR *Words; } PROPERTY_NAME;

typedef enum { IS_EQUAL, IS_NOT_EQUAL, IS_GREATER, IS_LESS, IS_AT_MOST, IS_AT_LEAST, IS_LIKE, IS_OF_CLASS } COMPARISON;
typedef enum { COMPARES, NOT_OF, ALL_OF, ONE_OF } CONDITION_KIND;

typedef struct _CONDITION CONDITION;
struct _CONDITION {
    CONDITION     *MadeBefore;                  /* all of a query's hang together to be freed    */
    CONDITION_KIND Kind;
    BOOL           HasLike;                     /* itself or one below it: it is looked at here  */
    BOOL           HasKnown, HasUnknown;        /* the same: a comparison the service can check, and
                                                   one it cannot (READER.Unknown)                */
    DWORD          Begin, End;                  /* its place in the query's text                 */
    CONDITION     *Parts;                       /* not of COMPARES: what it is made of, one for NOT_OF, ... */
    CONDITION     *NextPart;                    /* ... however many for the others: a list, not a tree as
                                                   deep as a query is long                       */
    COMPARISON     Comparison;                  /* COMPARES: a property with ...                 */
    PROPERTY_NAME  Property;
    BOOL           IsWithProperty;
    PROPERTY_NAME  Other;                       /* ... another one ...                           */
    WMI_VALUE      Constant;                    /* ... or what stands in the query ...           */
    DWORD          OtherBegin, OtherEnd;        /* ... either of them at this place              */
};

/* The properties of a query: "SELECT Name, Handle ...". */
typedef struct _QUERY_PROPERTY QUERY_PROPERTY;
struct _QUERY_PROPERTY { QUERY_PROPERTY *Next; PROPERTY_NAME Name; };

typedef struct _LIKE_QUERY {
    LONG volatile   References;                 /* one for each enumerator and sink              */
    CONDITION      *Where;
    CONDITION      *LastMade;
    QUERY_PROPERTY *Asked;                      /* NULL: all ("SELECT *")                        */
    QUERY_PROPERTY *Added;                      /* ... for the condition's sake                  */
    BOOL            HasAll;                     /* the service is asked for all of them: one that
                                                   matters is unknown to it                      */
    BOOL            IsLocatable;                /* WBEM_FLAG_ENSURE_LOCATABLE: the path, too     */
    BOOL            AreFilters;                 /* the answers are filters of permanent subscriptions
                                                   (exwbem_filterobjects.c)                      */
    WCHAR          *Words;                      /* the names' memory                             */
} LIKE_QUERY;

/* Among the flags of ReadLikeQuery, and none of WMI's: a query for the event system inside
   the service. It looks at events before the properties nobody has asked for are taken away,
   and it can count them (GROUP). */
#define QUERY_OF_THE_EVENT_SYSTEM       0x40000000

/* exwbem_query.c. S_FALSE_: there is no LIKE in it, or it is no query Windows XP would take,
   and it goes to the service as it is. S_OK_: `forTheService` (the caller's to free) goes
   there; its answers are those of the query and more, and IsAnswer tells which ones are the
   query's. `query` is NULL when the program asks for no answers but for their class
   (WBEM_FLAG_PROTOTYPE). */
HRESULT ReadLikeQuery(LPCWSTR language, LPCWSTR text, LONG flags, LIKE_QUERY **query, BSTR *forTheService);
void    ReleaseLikeQuery(LIKE_QUERY *query);
/* One without a condition, whose answers are filters; NULL: no memory. */
LIKE_QUERY *NewQueryForFilters(void);
/* "SELECT Name, Handle ...", and not "SELECT *" or anything else. */
BOOL    AsksForSome(LPCWSTR text);
/* The classes a query names, the one it asks and those behind each ISA, one after the other
   until `isFine` says FALSE of one. FALSE: it has. */
BOOL    LookAtClasses(LPCWSTR text, BOOL (*isFine)(LPCWSTR className, PVOID context), PVOID context);

/* exwbem_condition.c */
BOOL    IsAnswer(const LIKE_QUERY *query, WBEM_OBJECT *object);

/* exwbem_select.c: the object the program gets for an answer, with a reference. */
WBEM_OBJECT *SelectAsked(const LIKE_QUERY *query, WBEM_OBJECT *object);

#endif /* EXWBEM_QUERY_H */
