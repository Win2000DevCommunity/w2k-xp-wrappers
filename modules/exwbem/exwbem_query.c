/*===========================================================================
  exwbem_query.c -- a WQL query with Windows XP's LIKE, read as Windows XP reads it, and
                    made into one that Windows 2000's WMI service takes.

  WHY
  ---
      SELECT * FROM Win32_Process WHERE Name LIKE 'w%'
  is a query for Windows XP's WMI service. Windows 2000's language has no LIKE: it answers
  WBEM_E_INVALID_QUERY. Everything else in the two languages is the same.

  WHAT WINDOWS XP DOES (wbemcomn.dll 5.1.2600.5512, read with its symbols: QL1_Parser)
  -----------------------------------------------------------------------------------
      SELECT properties FROM class [WITHIN seconds] [WHERE condition] [GROUP ...]
      condition:   term { OR term }
      term:        simple { AND simple }
      simple:      NOT simple | ( condition ) | property comparison | constant comparison
      comparison:  LIKE, ISA, <, >, <=, >=  with a constant or another property,
                   =, !=, <>, IS [NOT]      with these or NULL
  The service hands the query to the provider, when that can read queries, or has it make
  all instances, and looks at every one that comes itself.

  HOW IT IS DONE HERE
  -------------------
  This runs in the program that asks (exwbem_namespace.c). A query without LIKE goes to the
  service as it is, and so does one that is wrong: the service says what about it. One with
  LIKE is read into a tree. Two queries come out of that:
    - The one for the service has every part of the condition that can be asked without
      LIKE, and in the place of each LIKE something that is always so:
          Name LIKE 'w%' AND Priority > 8
          (Name >= 'w%' OR Name IS NULL OR NOT Name IS NULL) AND Priority > 8
      Its answers are those that were asked for, and more, though not all processes. And it
      says what Windows XP's service would say when there is no such property, or when its
      kind and the text do not go together: "Priority LIKE 'w%'" is a wrong query there,
      "Priority LIKE '8'" is not, and both services check LIKE's sides as they check those
      of "<".
    - The conditions with a LIKE in them are looked at here, with each answer
      (exwbem_condition.c, exwbem_answers.c). For that the service gives a few properties
      more than the program has asked for, when it has not asked for all; they are taken
      away again (exwbem_select.c).
  An event query whose events are to be counted (GROUP) cannot be split like that. It goes to
  the service as it is, whose event system does the same inside (exwbem_eventsystem.c).

  PROPERTIES THE SERVICE DOES NOT HAVE
  ------------------------------------
  Windows XP's events have a TIME_CREATED and a SECURITY_DESCRIPTOR (exwbem_eventtime.c), its
  filters of permanent subscriptions an EventNamespace and an EventAccess
  (exwbem_filterobjects.c); Windows 2000's service does not know them. A comparison with one of
  them is looked at here like one with LIKE, but the service cannot check it: nothing of it is
  left in the query for the service. When one of them matters, the service is asked for all
  properties.
===========================================================================*/
#include "exwbem_query.h"

__declspec(dllimport) INT     WINAPI lstrlenW(LPCWSTR text);
__declspec(dllimport) BSTR    WINAPI SysAllocString(LPCWSTR text);
__declspec(dllimport) BSTR    WINAPI SysAllocStringLen(LPCWSTR text, UINT length);
__declspec(dllimport) void    WINAPI SysFreeString(BSTR text);
__declspec(dllimport) HRESULT WINAPI VariantClear(WMI_VALUE *value);
__declspec(dllimport) HRESULT WINAPI VariantChangeTypeEx(WMI_VALUE *changed, const WMI_VALUE *value, DWORD locale, WORD flags, WORD kind);

#define DEEPEST_CONDITION               200u            /* NOT and brackets in each other */
#define WBEM_FLAG_PROTOTYPE_            0x2             /* the answer is a class with the properties asked for */
#define WBEM_FLAG_ENSURE_LOCATABLE_     0x100           /* every answer has its path */

/*---------------------------------------------------------------------------
  Words and signs, as Windows XP's and Windows 2000's service take a query apart (the
  same table in both, Ql_1_LexTable).
---------------------------------------------------------------------------*/
typedef enum {
    THE_END, NOT_KNOWN, WORD_AS_IT_IS, TEXT_IN_QUOTES, WHOLE_NUMBER, REAL_NUMBER, DOT, COMMA, STAR, OPENING, CLOSING,
    EQUAL, NOT_EQUAL, GREATER, LESS, AT_MOST, AT_LEAST,
    SELECT, FROM, WHERE, LIKE, OR, AND, NOT, IS, NULL_VALUE, WITHIN, ISA, GROUP, TRUE_VALUE, FALSE_VALUE
} SIGN;

typedef struct {
    LPCWSTR     Text;                           /* the whole query                                   */
    DWORD       At;                             /* the next character                                */
    SIGN        Sign;                           /* what has been read last, ...                      */
    DWORD       Begin, End;                     /* ... where it stands ...                           */
    WCHAR      *Value;                          /* ... and its characters, a text's without quotation
                                                   marks and backslashes, with a NUL                 */
    WCHAR      *Free;                           /* room for the next value                           */
    LIKE_QUERY *Query;                          /* what has been made of it                          */
    BOOL        IsOfTheEventSystem;
    const LPCWSTR *Unknown;                     /* the properties the service does not have, or not as
                                                   the program sees them; the last one is NULL       */
    DWORD       Depth;
    BOOL        IsWithoutMemory;
} READER;

static BOOL IsLetter(WCHAR character)
{
    WCHAR small = (WCHAR)(character | 0x20);
    return (small >= 'a' && small <= 'z') || character == '_' || (character >= 0x80 && character <= 0xFFFD);
}
static BOOL IsDigit(WCHAR character) { return character >= '0' && character <= '9'; }
static BOOL IsBlank(WCHAR character) { return character == ' ' || character == '\t' || character == '\r' || character == '\n'; }

/* The words that have a meaning. A property may be called Group where only a property can
   stand: `isGroupAWord`. */
static SIGN MeaningOf(LPCWSTR word, BOOL isGroupAWord)
{
    static const struct { LPCWSTR Word; SIGN Sign; } meanings[] = {
        { L"SELECT", SELECT }, { L"FROM", FROM }, { L"WHERE", WHERE }, { L"LIKE", LIKE }, { L"OR", OR }, { L"AND", AND }, { L"NOT", NOT },
        { L"IS", IS }, { L"NULL", NULL_VALUE }, { L"WITHIN", WITHIN }, { L"ISA", ISA }, { L"BY", NOT_KNOWN }, { L"HAVING", NOT_KNOWN },
        { L"TRUE", TRUE_VALUE }, { L"FALSE", FALSE_VALUE },
    };
    DWORD index;
    if (!isGroupAWord && ExWmiSameName(word, L"GROUP")) return GROUP;
    for (index = 0; index < sizeof(meanings) / sizeof(meanings[0]); index++)
        if (ExWmiSameName(word, meanings[index].Word)) return meanings[index].Sign;
    return WORD_AS_IT_IS;
}

/* From the quotation mark on: up to the same one. A backslash takes the meaning from it and
   from another backslash; before anything else, and at a line's end, the text is wrong. */
static SIGN ReadText(READER *reader)
{
    WCHAR quotationMark = reader->Text[reader->At++], character;
    while ((character = reader->Text[reader->At]) != quotationMark) {
        if (character == 0 || character == '\n' || character == '\r') return NOT_KNOWN;
        if (character == '\\') {
            character = reader->Text[++reader->At];
            if (character != quotationMark && character != '\\') return NOT_KNOWN;
        }
        *reader->Free++ = character;
        reader->At++;
    }
    reader->At++;
    return TEXT_IN_QUOTES;
}

/* From the first digit, or the point before it, on. */
static SIGN ReadNumber(READER *reader)
{
    BOOL isReal = FALSE;
    for (;;) {
        WCHAR character = reader->Text[reader->At];
        if (character == '.' || (character | 0x20) == 'e') {
            if (character == '.' && isReal) break;
            isReal = TRUE;
        } else if (!IsDigit(character) && !(isReal && (character == '+' || character == '-'))) {
            break;
        }
        *reader->Free++ = character;
        reader->At++;
    }
    return isReal ? REAL_NUMBER : WHOLE_NUMBER;
}

/* One of two signs: the longer one when `second` follows. */
static SIGN OneOrTwo(READER *reader, WCHAR second, SIGN two, SIGN one)
{
    if (reader->Text[reader->At] != second) return one;
    reader->At++;
    return two;
}

static SIGN ReadSign(READER *reader, BOOL isGroupAWord)
{
    WCHAR character = reader->Text[reader->At], *word = reader->Free;
    if (character == 0) return THE_END;
    if (character == '"' || character == '\'') return ReadText(reader);
    if (IsDigit(character) || (character == '.' && IsDigit(reader->Text[reader->At + 1]))) return ReadNumber(reader);
    if (IsLetter(character)) {
        for (; IsLetter(character) || IsDigit(character); character = reader->Text[++reader->At]) *reader->Free++ = character;
        *reader->Free = 0;
        return MeaningOf(word, isGroupAWord);
    }
    reader->At++;
    switch (character) {
    case '.': return DOT;
    case ',': return COMMA;
    case '*': return STAR;
    case '(': return OPENING;
    case ')': return CLOSING;
    case '=': return EQUAL;
    case '>': return OneOrTwo(reader, '=', AT_LEAST, GREATER);
    case '<': return reader->Text[reader->At] == '>' ? OneOrTwo(reader, '>', NOT_EQUAL, LESS) : OneOrTwo(reader, '=', AT_MOST, LESS);
    case '!': return OneOrTwo(reader, '=', NOT_EQUAL, NOT_KNOWN);
    case '-':
    case '+':
        while (reader->Text[reader->At] == ' ') reader->At++;
        if (!IsDigit(reader->Text[reader->At])) return NOT_KNOWN;
        if (character == '-') *reader->Free++ = '-';
        return ReadNumber(reader);
    default:
        return NOT_KNOWN;
    }
}

static void Advance(READER *reader, BOOL isGroupAWord)
{
    while (IsBlank(reader->Text[reader->At])) reader->At++;
    reader->Begin = reader->At;
    reader->Value = reader->Free;
    reader->Sign = ReadSign(reader, isGroupAWord);
    reader->End = reader->At;
    *reader->Free++ = 0;
}
#define A_PROPERTY_MAY_FOLLOW           TRUE
#define SOMETHING_ELSE_FOLLOWS          FALSE

static PVOID Allocate(READER *reader, SIZE_T bytes)
{
    PVOID memory = ExwbemAllocateEmpty(bytes);
    if (memory == NULL) reader->IsWithoutMemory = TRUE;
    return memory;
}

/*---------------------------------------------------------------------------
  The condition. Each routine returns with the first sign behind its part, or NULL: the
  query is wrong, or there is no memory.
---------------------------------------------------------------------------*/
static CONDITION *ReadOneOf(READER *reader);

/* `part`: the first one it is made of, or NULL. */
static CONDITION *NewCondition(READER *reader, CONDITION_KIND kind, DWORD begin, CONDITION *part)
{
    CONDITION *condition = (CONDITION *)Allocate(reader, sizeof(CONDITION));
    if (condition == NULL) return NULL;
    condition->MadeBefore = reader->Query->LastMade;
    reader->Query->LastMade = condition;
    condition->Kind = kind;
    condition->Begin = begin;
    condition->Parts = part;
    if (part != NULL) {
        condition->HasLike = part->HasLike;
        condition->HasKnown = part->HasKnown;
        condition->HasUnknown = part->HasUnknown;
        condition->End = part->End;
    }
    return condition;
}

/* "TargetInstance.Name" */
static BOOL ReadPropertyName(READER *reader, PROPERTY_NAME *name)
{
    name->Count = 0;
    name->Words = reader->Value;
    while (reader->Sign == WORD_AS_IT_IS) {
        name->Count++;
        Advance(reader, SOMETHING_ELSE_FOLLOWS);
        if (reader->Sign != DOT) return TRUE;
        reader->Free = reader->Value;                           /* the next word directly behind this one */
        Advance(reader, A_PROPERTY_MAY_FOLLOW);
    }
    return FALSE;
}

/* What the service does not know: of an event, of a filter (its query is among them: another
   namespace stands in front of it there), and of anything else. */
static const WCHAR kFilterClass[] = L"__EventFilter";
static const LPCWSTR kUnknownOfEvents[] = { L"TIME_CREATED", L"SECURITY_DESCRIPTOR", NULL };
static const LPCWSTR kUnknownOfFilters[] = { L"EventNamespace", L"EventAccess", L"Query", NULL };
static const LPCWSTR kNothingIsUnknown[] = { NULL };

static BOOL IsUnknown(const READER *reader, const PROPERTY_NAME *name)
{
    const LPCWSTR *unknown = reader->Unknown;
    while (*unknown != NULL && !(name->Count == 1 && ExWmiSameName(name->Words, *unknown))) unknown++;
    return *unknown != NULL;
}

/* The text of a value; NULL without memory. */
static BSTR MakeText(READER *reader, LPCWSTR characters)
{
    BSTR text = SysAllocString(characters);
    if (text == NULL) reader->IsWithoutMemory = TRUE;
    return text;
}

/* A number as Windows XP keeps it: in 32 bits when it fits, else its digits. */
static BOOL TakeWholeNumber(READER *reader, WMI_VALUE *value)
{
    LPCWSTR digits = reader->Value;
    BOOL isNegative = *digits == '-', fits = TRUE;
    LPCWSTR at = digits + isNegative;
    DWORD number = 0, most = isNegative ? 0x80000000UL : 0x7FFFFFFFUL;
    for (; *at != 0 && fits; at++) {
        DWORD digit = (DWORD)(*at - '0');
        fits = number <= (most - digit) / 10;
        number = number * 10 + digit;
    }
    value->Kind = fits ? VT_I4_ : VT_BSTR_;
    if (fits) value->Number = (LONG)(isNegative ? 0 - number : number);
    else value->Text = MakeText(reader, digits);
    return fits || value->Text != NULL;
}

static BOOL TakeRealNumber(READER *reader, WMI_VALUE *value)
{
    WMI_VALUE text = { VT_BSTR_, { 0, 0, 0 }, { 0 } };
    HRESULT result;
    text.Text = MakeText(reader, reader->Value);
    if (text.Text == NULL) return FALSE;
    result = VariantChangeTypeEx(value, &text, NUMBERS_IN_ENGLISH, 0, VT_R8_);
    SysFreeString(text.Text);
    return EXWMI_SUCCEEDED(result);
}

/* What stands in the query. FALSE: it is no constant (`isWrong` stays), or a wrong one. */
static BOOL ReadConstant(READER *reader, WMI_VALUE *value, BOOL *isWrong)
{
    BOOL isTaken = TRUE;
    switch (reader->Sign) {
    case TEXT_IN_QUOTES:
        value->Text = MakeText(reader, reader->Value);
        value->Kind = VT_BSTR_;
        isTaken = value->Text != NULL;                          /* NULL: the variant is cleared with its condition */
        break;
    case WHOLE_NUMBER: isTaken = TakeWholeNumber(reader, value); break;
    case REAL_NUMBER:  isTaken = TakeRealNumber(reader, value); break;
    case TRUE_VALUE:
    case FALSE_VALUE:
        value->Kind = VT_BOOL_;
        value->Truth = reader->Sign == TRUE_VALUE ? -1 : 0;
        break;
    case NULL_VALUE:   value->Kind = VT_NULL_; break;
    default:           return FALSE;
    }
    if (!isTaken) *isWrong = TRUE;
    else Advance(reader, SOMETHING_ELSE_FOLLOWS);
    return isTaken;
}

static BOOL ReadComparison(READER *reader, CONDITION *condition)
{
    static const struct { SIGN Sign; COMPARISON Comparison; } comparisons[] = {
        { EQUAL, IS_EQUAL }, { NOT_EQUAL, IS_NOT_EQUAL }, { GREATER, IS_GREATER }, { LESS, IS_LESS }, { AT_MOST, IS_AT_MOST },
        { AT_LEAST, IS_AT_LEAST }, { LIKE, IS_LIKE }, { ISA, IS_OF_CLASS },
    };
    DWORD index;
    for (index = 0; index < sizeof(comparisons) / sizeof(comparisons[0]); index++) {
        if (reader->Sign != comparisons[index].Sign) continue;
        condition->Comparison = comparisons[index].Comparison;
        condition->HasLike = condition->Comparison == IS_LIKE;
        Advance(reader, A_PROPERTY_MAY_FOLLOW);
        return TRUE;
    }
    return FALSE;
}

/* "IS NULL", "IS NOT NULL" */
static BOOL ReadIsNull(READER *reader, CONDITION *condition)
{
    Advance(reader, SOMETHING_ELSE_FOLLOWS);
    condition->Comparison = reader->Sign == NOT ? IS_NOT_EQUAL : IS_EQUAL;
    if (reader->Sign == NOT) Advance(reader, SOMETHING_ELSE_FOLLOWS);
    if (reader->Sign != NULL_VALUE) return FALSE;
    condition->Constant.Kind = VT_NULL_;
    condition->OtherBegin = reader->Begin;
    condition->OtherEnd = reader->End;
    Advance(reader, SOMETHING_ELSE_FOLLOWS);
    return TRUE;
}

/* "5 < Priority" is "Priority > 5" */
static COMPARISON SeenFromTheOtherSide(COMPARISON comparison)
{
    switch (comparison) {
    case IS_GREATER:  return IS_LESS;
    case IS_LESS:     return IS_GREATER;
    case IS_AT_MOST:  return IS_AT_LEAST;
    case IS_AT_LEAST: return IS_AT_MOST;
    default:          return comparison;
    }
}

static CONDITION *ReadCompares(READER *reader)
{
    CONDITION *condition = NewCondition(reader, COMPARES, reader->Begin, NULL);
    BOOL isWrong = FALSE, isRead;
    if (condition == NULL) return NULL;
    if (reader->Sign == WORD_AS_IT_IS) {
        if (!ReadPropertyName(reader, &condition->Property)) return NULL;
        if (reader->Sign == IS) {
            isRead = ReadIsNull(reader, condition);
        } else {
            if (!ReadComparison(reader, condition)) return NULL;
            condition->OtherBegin = reader->Begin;
            isRead = ReadConstant(reader, &condition->Constant, &isWrong);
            if (!isRead && !isWrong) isRead = condition->IsWithProperty = ReadPropertyName(reader, &condition->Other);
            condition->OtherEnd = reader->Begin;                /* up to the next sign: blanks do no harm */
        }
    } else {
        condition->OtherBegin = reader->Begin;
        isRead = ReadConstant(reader, &condition->Constant, &isWrong);
        condition->OtherEnd = reader->Begin;
        isRead = isRead && ReadComparison(reader, condition) && condition->Comparison != IS_OF_CLASS &&
                 ReadPropertyName(reader, &condition->Property);
        condition->Comparison = SeenFromTheOtherSide(condition->Comparison);
    }
    condition->End = reader->Begin;
    condition->HasUnknown = isRead && (IsUnknown(reader, &condition->Property) || (condition->IsWithProperty && IsUnknown(reader, &condition->Other)));
    condition->HasKnown = !condition->HasUnknown;
    if (condition->HasUnknown) condition->HasLike = TRUE;
    return isRead ? condition : NULL;
}

static CONDITION *ReadSimple(READER *reader)
{
    CONDITION *condition;
    DWORD begin = reader->Begin;
    if (reader->Sign != NOT && reader->Sign != OPENING) return ReadCompares(reader);
    if (++reader->Depth > DEEPEST_CONDITION) return NULL;
    if (reader->Sign == NOT) {
        Advance(reader, A_PROPERTY_MAY_FOLLOW);
        condition = ReadSimple(reader);
        if (condition != NULL) condition = NewCondition(reader, NOT_OF, begin, condition);
    } else {
        Advance(reader, A_PROPERTY_MAY_FOLLOW);
        condition = ReadOneOf(reader);
        if (condition == NULL || reader->Sign != CLOSING) return NULL;
        condition->Begin = begin;                               /* with its brackets */
        condition->End = reader->End;
        Advance(reader, SOMETHING_ELSE_FOLLOWS);
    }
    reader->Depth--;
    return condition;
}

/* Parts with `sign` between them; one alone stays what it is. */
static CONDITION *ReadParts(READER *reader, CONDITION *(*readPart)(READER *), SIGN sign, CONDITION_KIND kind)
{
    CONDITION *last = readPart(reader), *whole;
    if (last == NULL || reader->Sign != sign) return last;
    whole = NewCondition(reader, kind, last->Begin, last);
    while (whole != NULL && reader->Sign == sign) {
        Advance(reader, A_PROPERTY_MAY_FOLLOW);
        last->NextPart = readPart(reader);
        last = last->NextPart;
        if (last == NULL) return NULL;
        whole->HasLike = whole->HasLike || last->HasLike;
        whole->HasKnown = whole->HasKnown || last->HasKnown;
        whole->HasUnknown = whole->HasUnknown || last->HasUnknown;
        whole->End = last->End;
    }
    return whole;
}

static CONDITION *ReadAllOf(READER *reader) { return ReadParts(reader, ReadSimple, AND, ALL_OF); }
static CONDITION *ReadOneOf(READER *reader) { return ReadParts(reader, ReadAllOf, OR, ONE_OF); }

/*---------------------------------------------------------------------------
  The whole query.
---------------------------------------------------------------------------*/

/* Whether there may be something in the query that is to be looked at here. In most there is
   not, and they need not be read. */
static BOOL IsWorthReading(LPCWSTR text, BOOL isOfTheEventSystem)
{
    const LPCWSTR *unknown = kUnknownOfEvents;
    if (ExWmiHasWord(text, L"LIKE")) return TRUE;
    if (!isOfTheEventSystem) return ExWmiHasWord(text, kFilterClass);
    while (*unknown != NULL && !ExWmiHasWord(text, *unknown)) unknown++;
    return *unknown != NULL;
}

static void ForgetProperties(QUERY_PROPERTY **properties)
{
    while (*properties != NULL) {
        QUERY_PROPERTY *property = *properties;
        *properties = property->Next;
        ExwbemFree(property);
    }
}

/* "Name, Handle", or "*". `end`: where the list ends. */
static BOOL ReadPropertyList(READER *reader, DWORD *end)
{
    QUERY_PROPERTY **next = &reader->Query->Asked;
    BOOL areAll = FALSE;
    do {
        Advance(reader, A_PROPERTY_MAY_FOLLOW);
        if (reader->Sign == STAR) {
            areAll = TRUE;
            Advance(reader, SOMETHING_ELSE_FOLLOWS);
        } else {
            *next = (QUERY_PROPERTY *)Allocate(reader, sizeof(QUERY_PROPERTY));
            if (*next == NULL || !ReadPropertyName(reader, &(*next)->Name)) return FALSE;
            next = &(*next)->Next;
        }
        *end = reader->Begin;
    } while (reader->Sign == COMMA);
    if (areAll) ForgetProperties(&reader->Query->Asked);        /* what else is in the list does not matter */
    return TRUE;
}

/* Whether one that is unknown to the service is asked for or looked at. */
static BOOL NeedsUnknown(const READER *reader)
{
    const QUERY_PROPERTY *asked = reader->Query->Asked;
    if (reader->Query->Where != NULL && reader->Query->Where->HasUnknown) return TRUE;
    while (asked != NULL && !IsUnknown(reader, &asked->Name)) asked = asked->Next;
    return asked != NULL;
}

/* `places`: where the list ends, and where the condition begins and ends. FALSE: it is wrong,
   or there is nothing in it to be looked at here. */
typedef struct { DWORD ListEnd, WhereBegin, WhereEnd; } PLACES;

static BOOL ReadWholeQuery(READER *reader, PLACES *places)
{
    LIKE_QUERY *query = reader->Query;
    Advance(reader, SOMETHING_ELSE_FOLLOWS);
    if (reader->Sign != SELECT || !ReadPropertyList(reader, &places->ListEnd) || reader->Sign != FROM) return FALSE;
    Advance(reader, SOMETHING_ELSE_FOLLOWS);
    if (reader->Sign != WORD_AS_IT_IS) return FALSE;            /* the class */
    reader->Unknown = reader->IsOfTheEventSystem ? kUnknownOfEvents : ExWmiSameName(reader->Value, kFilterClass) ? kUnknownOfFilters : kNothingIsUnknown;
    Advance(reader, SOMETHING_ELSE_FOLLOWS);
    if (reader->Sign == WITHIN) {
        Advance(reader, SOMETHING_ELSE_FOLLOWS);
        if (reader->Sign != WHOLE_NUMBER && reader->Sign != REAL_NUMBER) return FALSE;
        Advance(reader, SOMETHING_ELSE_FOLLOWS);
    }
    places->WhereBegin = places->WhereEnd = reader->Begin;
    if (reader->Sign == WHERE) {
        Advance(reader, A_PROPERTY_MAY_FOLLOW);
        query->Where = ReadOneOf(reader);
        if (query->Where == NULL) return FALSE;
        places->WhereEnd = reader->Begin;
    }
    query->HasAll = NeedsUnknown(reader);
    return ((query->Where != NULL && query->Where->HasLike) || query->HasAll) &&
           (reader->Sign == THE_END || (reader->Sign == GROUP && reader->IsOfTheEventSystem));
}

/* A property that is looked at here must come with the answers. WMI has a property as a
   whole or not at all: of "TargetInstance.Name" the first word counts. */
static BOOL IsAmong(const QUERY_PROPERTY *properties, LPCWSTR name)
{
    while (properties != NULL && !ExWmiSameName(properties->Name.Words, name)) properties = properties->Next;
    return properties != NULL;
}

/* FALSE, here and below: no memory. */
static BOOL AddProperty(READER *reader, const PROPERTY_NAME *name)
{
    LIKE_QUERY *query = reader->Query;
    QUERY_PROPERTY *added;
    if (name->Count == 0 || IsAmong(query->Asked, name->Words) || IsAmong(query->Added, name->Words) ||
        ExWmiSameName(name->Words, L"__THIS")) return TRUE;
    added = (QUERY_PROPERTY *)Allocate(reader, sizeof(QUERY_PROPERTY));
    if (added == NULL) return FALSE;
    added->Name = *name;
    added->Next = query->Added;
    query->Added = added;
    return TRUE;
}

static BOOL AddProperties(READER *reader, const CONDITION *condition, BOOL isLookedAtHere)
{
    const CONDITION *part;
    if (!isLookedAtHere && !condition->HasLike) return TRUE;    /* the service looks at it (IsAnswer) */
    if (condition->Kind == COMPARES) return AddProperty(reader, &condition->Property) && AddProperty(reader, &condition->Other);
    if (condition->Kind != ALL_OF) isLookedAtHere = TRUE;
    for (part = condition->Parts; part != NULL; part = part->NextPart) if (!AddProperties(reader, part, isLookedAtHere)) return FALSE;
    return TRUE;
}

/*---------------------------------------------------------------------------
  The query for the service.
---------------------------------------------------------------------------*/

/* Without `Room`, the characters are counted. */
typedef struct { LPCWSTR Source; WCHAR *Room; DWORD Count; } WRITER;

static void WriteCharacters(WRITER *writer, LPCWSTR characters, DWORD count)
{
    DWORD index;
    if (writer->Room != NULL) for (index = 0; index < count; index++) writer->Room[writer->Count + index] = characters[index];
    writer->Count += count;
}
static void WriteWords(WRITER *writer, LPCWSTR words) { WriteCharacters(writer, words, (DWORD)lstrlenW(words)); }
static void WritePart(WRITER *writer, DWORD begin, DWORD end) { WriteCharacters(writer, writer->Source + begin, end - begin); }

static void WritePropertyName(WRITER *writer, const PROPERTY_NAME *name)
{
    LPCWSTR word = name->Words;
    DWORD index;
    for (index = 0; index < name->Count; index++) {
        if (index != 0) WriteWords(writer, L".");
        WriteWords(writer, word);
        while (*word++ != 0) { }
    }
}

/* What is always so, for every object there may be: the property has no value, or not so.
   The comparison before it is there for the service to check its two sides, whatever comes
   out of it; LIKE's as those of ">=". */
static void WriteAlwaysSo(WRITER *writer, const CONDITION *condition)
{
    static const LPCWSTR signs[] = { L" = ", L" != ", L" > ", L" < ", L" <= ", L" >= ", L" >= ", L" ISA " };    /* by COMPARISON */
    WriteWords(writer, L"(");
    WritePropertyName(writer, &condition->Property);
    WriteWords(writer, signs[condition->Comparison]);
    WritePart(writer, condition->OtherBegin, condition->OtherEnd);
    WriteWords(writer, L" OR ");
    WritePropertyName(writer, &condition->Property);
    WriteWords(writer, L" IS NULL OR NOT ");
    WritePropertyName(writer, &condition->Property);
    WriteWords(writer, L" IS NULL");
    if (condition->IsWithProperty) {                            /* only so the service looks whether there is one */
        WriteWords(writer, L" OR ");
        WritePropertyName(writer, &condition->Other);
        WriteWords(writer, L" IS NULL");
    }
    WriteWords(writer, L")");
}

/* What every object that meets the condition also meets, without LIKE. What stands behind a
   NOT must not become more: with a LIKE in it, nothing is left of it but its comparisons'
   sides (`isLeft` FALSE), all of them, for the service to check. The same is left of a list
   with OR when one of its parts cannot be written for the service at all. The condition has
   a part that can (HasKnown). */
static void WriteCondition(WRITER *writer, const CONDITION *condition, BOOL isLeft)
{
    const CONDITION *part;
    BOOL isFirst = TRUE;
    if (isLeft && !condition->HasLike) {
        WritePart(writer, condition->Begin, condition->End);
        return;
    }
    if (condition->Kind == COMPARES) {
        WriteAlwaysSo(writer, condition);
        return;
    }
    if (condition->Kind == NOT_OF || (condition->Kind == ONE_OF && condition->HasUnknown)) isLeft = FALSE;
    WriteWords(writer, L"(");
    for (part = condition->Parts; part != NULL; part = part->NextPart) {
        if (!part->HasKnown) continue;
        if (!isFirst) WriteWords(writer, isLeft && condition->Kind == ONE_OF ? L" OR " : L" AND ");
        WriteCondition(writer, part, isLeft);
        isFirst = FALSE;
    }
    WriteWords(writer, L")");
}

static void WriteQuery(WRITER *writer, const LIKE_QUERY *query, const PLACES *places)
{
    const QUERY_PROPERTY *added;
    if (query->HasAll) WriteWords(writer, L"SELECT *");
    else {
        WritePart(writer, 0, places->ListEnd);
        for (added = query->Added; added != NULL; added = added->Next) {
            WriteWords(writer, L", ");
            WriteWords(writer, added->Name.Words);
        }
    }
    WriteWords(writer, L" ");
    WritePart(writer, places->ListEnd, places->WhereBegin);
    if (query->Where != NULL && query->Where->HasKnown) {
        WriteWords(writer, L"WHERE ");
        WriteCondition(writer, query->Where, TRUE);
        WriteWords(writer, L" ");
    }
    WriteWords(writer, writer->Source + places->WhereEnd);
}

/*---------------------------------------------------------------------------
  What the other files call.
---------------------------------------------------------------------------*/
HRESULT ReadLikeQuery(LPCWSTR language, LPCWSTR text, LONG flags, LIKE_QUERY **query, BSTR *forTheService)
{
    BOOL isForAnswers = (flags & WBEM_FLAG_PROTOTYPE_) == 0, isOfTheEventSystem = (flags & QUERY_OF_THE_EVENT_SYSTEM) != 0;
    READER reader = { text };
    WRITER writer = { text };
    PLACES places;
    *query = NULL;
    *forTheService = NULL;
    if (language == NULL || text == NULL || !ExWmiSameName(language, L"WQL")) return S_FALSE_;
    if (!IsWorthReading(text, isOfTheEventSystem)) return S_FALSE_;
    reader.IsOfTheEventSystem = isOfTheEventSystem;
    reader.Unknown = kNothingIsUnknown;
    reader.Query = (LIKE_QUERY *)Allocate(&reader, sizeof(LIKE_QUERY));
    if (reader.Query == NULL) return WBEM_E_OUT_OF_MEMORY_;
    reader.Query->References = 1;
    reader.Query->IsLocatable = (flags & WBEM_FLAG_ENSURE_LOCATABLE_) != 0;
    /* Each sign's characters and a NUL: no more than twice as many as there are, and one for the end. */
    reader.Query->Words = reader.Free = (WCHAR *)Allocate(&reader, (2 * (SIZE_T)lstrlenW(text) + 2) * sizeof(WCHAR));
    if (reader.Free != NULL && ReadWholeQuery(&reader, &places) &&
        (!isForAnswers || isOfTheEventSystem || reader.Query->Asked == NULL || reader.Query->HasAll || AddProperties(&reader, reader.Query->Where, FALSE))) {
        WriteQuery(&writer, reader.Query, &places);
        *forTheService = SysAllocStringLen(NULL, writer.Count);
        reader.IsWithoutMemory = *forTheService == NULL;
        if (*forTheService != NULL) {
            writer.Room = *forTheService;
            writer.Count = 0;
            WriteQuery(&writer, reader.Query, &places);
            if (isForAnswers) *query = reader.Query;
        }
    }
    if (*query == NULL) ReleaseLikeQuery(reader.Query);
    if (reader.IsWithoutMemory) return WBEM_E_OUT_OF_MEMORY_;
    return *forTheService != NULL ? S_OK_ : S_FALSE_;
}

LIKE_QUERY *NewQueryForFilters(void)
{
    LIKE_QUERY *query = (LIKE_QUERY *)ExwbemAllocateEmpty(sizeof(LIKE_QUERY));
    if (query == NULL) return NULL;
    query->References = 1;
    query->AreFilters = TRUE;
    return query;
}

BOOL AsksForSome(LPCWSTR text)
{
    static const WCHAR kSelect[] = L"SELECT";
    DWORD index;
    while (IsBlank(*text)) text++;
    for (index = 0; kSelect[index] != 0; index++, text++) if (ExWmiSmallLetter(*text) != ExWmiSmallLetter(kSelect[index])) return FALSE;
    while (IsBlank(*text)) text++;
    return *text != '*';
}

BOOL LookAtClasses(LPCWSTR text, BOOL (*isFine)(LPCWSTR className, PVOID context), PVOID context)
{
    WCHAR *words = (WCHAR *)ExwbemAllocate((2 * (SIZE_T)lstrlenW(text) + 2) * sizeof(WCHAR));
    READER reader = { text };
    BOOL areFine = TRUE;
    SIGN before;
    if (words == NULL) return TRUE;
    reader.Free = words;
    do {
        before = reader.Sign;
        Advance(&reader, SOMETHING_ELSE_FOLLOWS);
        if ((before == FROM && reader.Sign == WORD_AS_IT_IS) || (before == ISA && reader.Sign == TEXT_IN_QUOTES)) areFine = isFine(reader.Value, context);
    } while (areFine && reader.Sign != THE_END && reader.Sign != NOT_KNOWN);
    ExwbemFree(words);
    return areFine;
}

void ReleaseLikeQuery(LIKE_QUERY *query)
{
    if (InterlockedDecrement(&query->References) != 0) return;
    while (query->LastMade != NULL) {
        CONDITION *condition = query->LastMade;
        query->LastMade = condition->MadeBefore;
        VariantClear(&condition->Constant);
        ExwbemFree(condition);
    }
    ForgetProperties(&query->Asked);
    ForgetProperties(&query->Added);
    if (query->Words != NULL) ExwbemFree(query->Words);
    ExwbemFree(query);
}
