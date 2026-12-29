/*===========================================================================
  exwbem_condition.c -- whether an object meets the condition of a query with LIKE.

  WHAT WINDOWS XP DOES (wbemcore.dll 5.1.2600.5512, read with its symbols and as machine
  code: CQlFilteringSink::Test and ::EvaluateToken; wbemcomn.dll: CLike)
  ----------------------------------------------------------------------------------------
  A comparison has one of three results: it is so, it is not so, or it cannot be said -- a
  property without a value is neither like 'a%' nor not. NOT leaves "cannot be said" as it
  is; with AND it wins over everything, with OR only over "not so". An object is an answer
  when the whole is so.

  How two values are compared depends on the property's type:
      references        as paths, equal or not;
      sint64, uint64, uint32    as numbers of 64 bits, from the digits in the query;
      char16            with a text of one character: by the character's number;
      datetime          with a text: as moments;
      everything else   made alike first (VariantChangeType: the smaller VARTYPE number
                        becomes the larger, so a number beside a text becomes a text) and
                        then compared, texts without regard to capitals.
  LIKE is a pattern for texts only, which numbers of up to 32 bits, real numbers and truth
  values have become by then. For the types in the list it means "is equal".

  The pattern:  %  any number of characters     [a-f]   one of these
                _  one character                [^a-f]  one character that is none of them
  In brackets a % and a _ stand for themselves. (In its documentation Microsoft writes
  [a=f] for the range; the code takes a '-' and has nothing for '='.) When nothing stands
  behind the bracket, no character counts as one of the set: 'COM[1-4]' is met by no text,
  'COM[^1-4]' by COM and any character. Programs written for Windows XP know it like that.

  HOW IT IS DONE HERE
  -------------------
  The same, in the program.
    - A text and a number of up to 32 bits, or a real one: as numbers, when the text is one.
      Windows XP's service makes the constant of a query what the property is before it
      looks at the first object, and refuses the query when that cannot be done -- which
      the service does here, too (exwbem_query.c). Texts remain for the properties of
      objects in objects, whose kind it does not know so early.
    - Numbers have a point in every language. Windows XP goes by the service's language.
    - Moments: Windows 2000's wbemcomn.dll, which every WMI object in the program comes from,
      exports the classes that its service reads them with (CDateTimeParser, CWbemTime);
      they are used here, for a query may have a moment in many forms.
    - A comparison of references is done with what stands behind the server and the
      namespace: Windows XP takes the paths apart and puts them together again.
===========================================================================*/
#include "exwbem_query.h"

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) PVOID   WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) INT     WINAPI WideCharToMultiByte(DWORD codePage, DWORD flags, LPCWSTR text, INT length, LPSTR bytes, INT room,
                                                         LPCSTR unknown, BOOL *isUnknownUsed);
__declspec(dllimport) HRESULT WINAPI VariantClear(WMI_VALUE *value);
__declspec(dllimport) HRESULT WINAPI VariantCopy(WMI_VALUE *copy, const WMI_VALUE *value);
__declspec(dllimport) HRESULT WINAPI VariantChangeTypeEx(WMI_VALUE *changed, const WMI_VALUE *value, DWORD locale, WORD flags, WORD kind);

int _fltused = 0;                               /* what the compiler wants of a module that has real numbers */

typedef enum { NOT_SO, SO, CANNOT_BE_SAID } VERDICT;

/* CIMTYPE of a property */
#define CIM_OBJECT_                     13
#define CIM_SINT64_                     20
#define CIM_UINT64_                     21
#define CIM_UINT32_                     19
#define CIM_DATETIME_                   101
#define CIM_REFERENCE_                  102
#define CIM_CHAR16_                     103

static const EXWMI_GUID kIidClassObject = EXWMI_IID_WBEM_CLASS_OBJECT;

static HRESULT ChangeKind(WMI_VALUE *value, WORD kind) { return VariantChangeTypeEx(value, value, NUMBERS_IN_ENGLISH, 0, kind); }

/*---------------------------------------------------------------------------
  The pattern of LIKE.
---------------------------------------------------------------------------*/
static WCHAR Capital(WCHAR character)
{
    WCHAR capital;
    if (character >= 'a' && character <= 'z') return (WCHAR)(character - 0x20);
    if (character < 0x80 || LCMapStringW(EXWMI_LOCALE_SYSTEM_DEFAULT, 0x0200UL /* LCMAP_UPPERCASE */, &character, 1, &capital, 1) != 1) return character;
    return capital;
}

/* A character and "[...]"; `next`: what stands behind the bracket. A '-' is one of the
   characters only as the first, a '^' unless it is the first. */
static BOOL IsInSet(LPCWSTR set, WCHAR character, LPCWSTR *next)
{
    LPCWSTR at = set + 1;
    BOOL isNegated = *at == '^', isIn = FALSE;
    WCHAR last = 0;
    character = Capital(character);
    if (isNegated) at++;
    for (; *at != 0 && *at != ']'; at++) {
        if (*at == '-' && last != 0) {
            if (at[1] == 0 || at[1] == ']') continue;
            at++;
            if (character >= last && character <= Capital(*at)) isIn = TRUE;
        } else if (character == Capital(*at)) {
            isIn = TRUE;
        }
        last = Capital(*at);
    }
    if (*at != 0) at++;
    *next = at;
    if (*at == 0) isIn = FALSE;                                 /* the end of the pattern: see above */
    return isIn != isNegated;
}

static BOOL IsLike(LPCWSTR text, LPCWSTR pattern)
{
    LPCWSTR behindPercent = NULL, triedFrom = NULL;
    while (*text != 0) {
        LPCWSTR next = pattern + 1;
        if (*pattern == '%') {                                  /* any number of characters: none, to begin with */
            behindPercent = pattern = next;
            triedFrom = text;
        } else if (*pattern != 0 && (*pattern == '[' ? IsInSet(pattern, *text, &next)
                                                     : *pattern == '_' || Capital(*pattern) == Capital(*text))) {
            pattern = next;
            text++;
        } else if (behindPercent != NULL) {                     /* one more */
            pattern = behindPercent;
            text = ++triedFrom;
        } else {
            return FALSE;
        }
    }
    while (*pattern == '%') pattern++;
    return *pattern == 0;
}

/*---------------------------------------------------------------------------
  Two values of one kind. `order`: below, 0 or above it, as the left one is less, equal or
  greater.
---------------------------------------------------------------------------*/
static VERDICT Verdict(BOOL isSo) { return isSo ? SO : NOT_SO; }

/* LIKE is the same as "is equal" where there is no text. */
static VERDICT ByOrder(COMPARISON comparison, INT order)
{
    switch (comparison) {
    case IS_EQUAL:
    case IS_LIKE:      return Verdict(order == 0);
    case IS_NOT_EQUAL: return Verdict(order != 0);
    case IS_GREATER:   return Verdict(order > 0);
    case IS_LESS:      return Verdict(order < 0);
    case IS_AT_MOST:   return Verdict(order <= 0);
    case IS_AT_LEAST:  return Verdict(order >= 0);
    default:           return CANNOT_BE_SAID;
    }
}

#define ORDER_OF(left, right) ((left) < (right) ? -1 : (left) > (right))

/* By the characters' numbers, small letters for capitals: the order is the same in every
   language, though no language's. */
static INT OrderOfTexts(LPCWSTR left, LPCWSTR right)
{
    INT order;
    do {
        order = (INT)ExWmiSmallLetter(*left) - (INT)ExWmiSmallLetter(*right);
    } while (order == 0 && *left++ != 0 && *right++ != 0);
    return order;
}

static VERDICT CompareTexts(COMPARISON comparison, LPCWSTR left, LPCWSTR right)
{
    return comparison == IS_LIKE ? Verdict(IsLike(left, right)) : ByOrder(comparison, OrderOfTexts(left, right));
}

static VERDICT CompareReals(COMPARISON comparison, double left, double right) { return ByOrder(comparison, ORDER_OF(left, right)); }

/*---------------------------------------------------------------------------
  Numbers of 64 bits, by their digits. The sign apart: no division, no overflow.
---------------------------------------------------------------------------*/
typedef struct { BOOL IsNegative; ULONGLONG Size; } BIG_NUMBER;

static BOOL ReadBigNumber(LPCWSTR digits, BOOL isSigned, BIG_NUMBER *number)
{
    ULONGLONG most = isSigned ? 0x7FFFFFFFFFFFFFFFULL : 0xFFFFFFFFFFFFFFFFULL;
    number->IsNegative = isSigned && *digits == '-';
    number->Size = 0;
    if (number->IsNegative) {
        digits++;
        most++;
    }
    for (; *digits >= '0' && *digits <= '9'; digits++) {
        ULONGLONG twice = number->Size + number->Size, next = (twice << 2) + twice + (DWORD)(*digits - '0');
        if (number->Size > 0x1999999999999999ULL || next < number->Size || next > most) return FALSE;
        number->Size = next;
    }
    if (number->Size == 0) number->IsNegative = FALSE;
    return *digits == 0;
}

static INT OrderOfBigNumbers(const BIG_NUMBER *left, const BIG_NUMBER *right)
{
    INT order = ORDER_OF(left->Size, right->Size);
    if (left->IsNegative != right->IsNegative) return left->IsNegative ? -1 : 1;
    return left->IsNegative ? -order : order;
}

/* `number`: the property's, when it is a uint32 (WMI keeps it as a signed one). */
static BOOL ReadPropertyNumber(const WMI_VALUE *value, LONG type, BIG_NUMBER *number)
{
    if (type != CIM_UINT32_ || value->Kind != VT_I4_) return value->Kind == VT_BSTR_ && ReadBigNumber(value->Text, type != CIM_UINT64_, number);
    number->IsNegative = FALSE;
    number->Size = (DWORD)value->Number;
    return TRUE;
}

/* sint64, uint64 and uint32, by the digits of the other value. */
static VERDICT CompareBigNumbers(COMPARISON comparison, const WMI_VALUE *property, LONG type, WMI_VALUE *other)
{
    BIG_NUMBER left, right;
    if (EXWMI_FAILED(ChangeKind(other, VT_BSTR_)) || !ReadPropertyNumber(property, type, &left) ||
        !ReadBigNumber(other->Text, type != CIM_UINT64_, &right)) return CANNOT_BE_SAID;
    return ByOrder(comparison, OrderOfBigNumbers(&left, &right));
}

/*---------------------------------------------------------------------------
  Moments. The two classes of wbemcomn.dll are C++; their methods take the object in ECX.
---------------------------------------------------------------------------*/
#define THISCALL                        __attribute__((thiscall))
#define ROOM_FOR_A_PARSER               256u            /* CDateTimeParser has 0x74 bytes */
#define DATETIME_CHARACTERS             26u             /* "yyyymmddhhmmss.mmmmmmsuuu" and a NUL */

typedef PVOID (THISCALL *MAKE_PARSER)(PVOID parser, LPCSTR text);
typedef void  (THISCALL *END_PARSER)(PVOID parser);
typedef BOOL  (THISCALL *IS_VALID)(PVOID parser);
typedef INT   (THISCALL *FILL_DMTF)(PVOID parser, WCHAR *text);
typedef BOOL  (THISCALL *SET_DMTF)(LONGLONG *moment, LPCWSTR text);

/* A constant's moment, in one of the many forms ("12/29/2026 10:00 PM", "20261229", ...),
   as WMI writes one. */
static BOOL ReadMoment(HMODULE wmi, LPCWSTR text, WCHAR dmtf[DATETIME_CHARACTERS])
{
    MAKE_PARSER makeParser = (MAKE_PARSER)GetProcAddress(wmi, "??0CDateTimeParser@@QAE@PBD@Z");
    END_PARSER  endParser  = (END_PARSER)GetProcAddress(wmi, "??1CDateTimeParser@@QAE@XZ");
    IS_VALID    isValid    = (IS_VALID)GetProcAddress(wmi, "?IsValidDateTime@CDateTimeParser@@QAEHXZ");
    FILL_DMTF   fillDmtf   = (FILL_DMTF)GetProcAddress(wmi, "?FillDMTF@CDateTimeParser@@QAEHPAG@Z");
    ULONGLONG parser[ROOM_FOR_A_PARSER / sizeof(ULONGLONG)];
    CHAR characters[MAX_PATH];
    BOOL isMoment;
    if (makeParser == NULL || endParser == NULL || isValid == NULL || fillDmtf == NULL ||
        WideCharToMultiByte(0, 0, text, -1, characters, sizeof(characters), NULL, NULL) == 0) return FALSE;
    makeParser(parser, characters);
    isMoment = isValid(parser);
    if (isMoment) fillDmtf(parser, dmtf);
    endParser(parser);
    return isMoment;
}

static VERDICT CompareMoments(COMPARISON comparison, LPCWSTR property, LPCWSTR constant)
{
    HMODULE wmi = GetModuleHandleW(L"wbemcomn.dll");
    SET_DMTF setDmtf = wmi != NULL ? (SET_DMTF)GetProcAddress(wmi, "?SetDMTF@CWbemTime@@QAEHPBG@Z") : NULL;
    WCHAR dmtf[DATETIME_CHARACTERS];
    LONGLONG left = 0, right = 0;
    if (setDmtf == NULL || !ReadMoment(wmi, constant, dmtf) || !setDmtf(&right, dmtf) || !setDmtf(&left, property)) return CANNOT_BE_SAID;
    return ByOrder(comparison, ORDER_OF(left, right));
}

/*---------------------------------------------------------------------------
  Everything else.
---------------------------------------------------------------------------*/

/* What stands behind the server and the namespace of an object's path. */
static LPCWSTR LocalPart(LPCWSTR path)
{
    LPCWSTR at, local = path;
    for (at = path; *at != 0 && *at != '"' && *at != '\'' && *at != '='; at++) if (*at == ':') local = at + 1;
    return local;
}

static VERDICT ComparePaths(COMPARISON comparison, const WMI_VALUE *left, const WMI_VALUE *right)
{
    if ((comparison != IS_EQUAL && comparison != IS_NOT_EQUAL) || left->Kind != VT_BSTR_ || right->Kind != VT_BSTR_) return CANNOT_BE_SAID;
    return ByOrder(comparison, OrderOfTexts(LocalPart(left->Text), LocalPart(right->Text)));
}

/* "TargetInstance ISA 'Win32_Process'" */
static VERDICT CompareClass(const WMI_VALUE *property, const WMI_VALUE *name)
{
    WBEM_OBJECT *object;
    VERDICT verdict;
    if (property->Kind != VT_UNKNOWN_ || property->Object == NULL || name->Kind != VT_BSTR_ ||
        EXWMI_FAILED(((COM_UNKNOWN *)property->Object)->Methods->QueryInterface((COM_UNKNOWN *)property->Object, &kIidClassObject,
                                                                                (PVOID *)&object))) return CANNOT_BE_SAID;
    verdict = Verdict(object->Methods->InheritsFrom(object, name->Text) == S_OK_);
    object->Methods->Release(object);
    return verdict;
}

static BOOL IsNumber(const WMI_VALUE *value)
{
    return value->Kind == VT_UI1_ || value->Kind == VT_I2_ || value->Kind == VT_I4_ || value->Kind == VT_R4_ || value->Kind == VT_R8_;
}

/* The two values made alike. */
static BOOL MakeAlike(WMI_VALUE *left, WMI_VALUE *right)
{
    if (IsNumber(left) && right->Kind == VT_BSTR_ && EXWMI_SUCCEEDED(ChangeKind(right, left->Kind))) return TRUE;
    if (left->Kind == VT_UI1_ && right->Kind != VT_UI1_ && EXWMI_FAILED(ChangeKind(left, VT_I4_))) return FALSE;
    if (right->Kind == VT_UI1_ && left->Kind != VT_UI1_ && EXWMI_FAILED(ChangeKind(right, VT_I4_))) return FALSE;
    return left->Kind == right->Kind || EXWMI_SUCCEEDED(left->Kind < right->Kind ? ChangeKind(left, right->Kind) : ChangeKind(right, left->Kind));
}

static VERDICT CompareAlike(COMPARISON comparison, const WMI_VALUE *left, const WMI_VALUE *right)
{
    switch (left->Kind) {
    case VT_BSTR_: return CompareTexts(comparison, left->Text, right->Text);
    case VT_I2_:   return ByOrder(comparison, ORDER_OF(left->Truth, right->Truth));
    case VT_I4_:   return ByOrder(comparison, ORDER_OF(left->Number, right->Number));
    case VT_UI1_:  return ByOrder(comparison, ORDER_OF(left->Bytes[0], right->Bytes[0]));
    case VT_R4_:   return CompareReals(comparison, left->Single, right->Single);
    case VT_R8_:   return CompareReals(comparison, left->Real, right->Real);
    case VT_BOOL_:
        if (comparison != IS_EQUAL && comparison != IS_NOT_EQUAL && comparison != IS_LIKE) return CANNOT_BE_SAID;
        return ByOrder(comparison, (left->Truth != 0) - (right->Truth != 0));
    default:       return CANNOT_BE_SAID;
    }
}

/* `other` may be changed. */
static VERDICT CompareValues(COMPARISON comparison, WMI_VALUE *property, LONG type, WMI_VALUE *other)
{
    BOOL isNothing = property->Kind == VT_NULL_, isOtherNothing = other->Kind == VT_NULL_;
    if (isNothing || isOtherNothing)
        return comparison == IS_EQUAL || comparison == IS_NOT_EQUAL ? Verdict((isNothing && isOtherNothing) == (comparison == IS_EQUAL))
                                                                    : CANNOT_BE_SAID;
    if (type == CIM_REFERENCE_) return ComparePaths(comparison, property, other);
    if (comparison == IS_OF_CLASS) return CompareClass(property, other);
    if (type == CIM_UINT32_ || type == CIM_SINT64_ || type == CIM_UINT64_) return CompareBigNumbers(comparison, property, type, other);
    if (type == CIM_CHAR16_ && other->Kind == VT_BSTR_) {
        if (property->Kind != VT_I2_ || other->Text[0] == 0 || other->Text[1] != 0) return CANNOT_BE_SAID;
        return ByOrder(comparison, ORDER_OF(property->Truth, (SHORT)other->Text[0]));
    }
    if (type == CIM_DATETIME_ && property->Kind == VT_BSTR_ && other->Kind == VT_BSTR_) return CompareMoments(comparison, property->Text, other->Text);
    return MakeAlike(property, other) ? CompareAlike(comparison, property, other) : CANNOT_BE_SAID;
}

/*---------------------------------------------------------------------------
  The tree.
---------------------------------------------------------------------------*/

/* "TargetInstance.Name": the object in a property, then its own one. "__THIS" is the
   object itself. Whether there is such a property; without memory that cannot be said, and
   nothing becomes an answer that is none. */
static VERDICT GetProperty(WBEM_OBJECT *object, const PROPERTY_NAME *name, WMI_VALUE *value, LONG *type)
{
    LPCWSTR word = name->Words;
    DWORD index;
    VERDICT isThere = SO;
    value->Kind = VT_UNKNOWN_;
    value->Object = object;
    *type = CIM_OBJECT_;
    object->Methods->AddRef(object);
    if (name->Count == 1 && ExWmiSameName(word, L"__THIS")) return SO;
    for (index = 0; index < name->Count && isThere == SO; index++) {
        WMI_VALUE next = { VT_EMPTY_, { 0, 0, 0 }, { 0 } };
        WBEM_OBJECT *in = NULL;
        HRESULT result = WBEM_E_NOT_FOUND_;
        if (value->Kind == VT_UNKNOWN_ && value->Object != NULL &&
            EXWMI_SUCCEEDED(((COM_UNKNOWN *)value->Object)->Methods->QueryInterface((COM_UNKNOWN *)value->Object, &kIidClassObject,
                                                                                    (PVOID *)&in))) {
            result = in->Methods->Get(in, word, 0, &next, type, NULL);
            in->Methods->Release(in);
        }
        if (EXWMI_FAILED(result)) isThere = result == WBEM_E_OUT_OF_MEMORY_ || result == E_OUTOFMEMORY_ ? CANNOT_BE_SAID : NOT_SO;
        VariantClear(value);
        *value = next;
        while (*word++ != 0) { }
    }
    if (isThere != SO) VariantClear(value);
    return isThere;
}

static VERDICT Compare(const CONDITION *condition, WBEM_OBJECT *object)
{
    WMI_VALUE value, other = { VT_EMPTY_, { 0, 0, 0 }, { 0 } };
    LONG type, otherType;
    VERDICT verdict = GetProperty(object, &condition->Property, &value, &type);
    if (verdict != SO) return verdict;
    if (condition->IsWithProperty) verdict = GetProperty(object, &condition->Other, &other, &otherType);
    else if (EXWMI_FAILED(VariantCopy(&other, &condition->Constant))) verdict = CANNOT_BE_SAID;
    if (verdict == SO) verdict = CompareValues(condition->Comparison, &value, type, &other);
    VariantClear(&other);
    VariantClear(&value);
    return verdict;
}

static VERDICT Evaluate(const CONDITION *condition, WBEM_OBJECT *object)
{
    BOOL isAnySo = FALSE, isAnyNotSo = FALSE, isAnyUnclear = FALSE;
    const CONDITION *part;
    if (condition->Kind == COMPARES) return Compare(condition, object);
    for (part = condition->Parts; part != NULL && !(isAnySo && condition->Kind == ONE_OF); part = part->NextPart) {
        VERDICT verdict = Evaluate(part, object);
        if (verdict == SO) isAnySo = TRUE;
        else if (verdict == NOT_SO) isAnyNotSo = TRUE;
        else isAnyUnclear = TRUE;
    }
    if (condition->Kind == ONE_OF && isAnySo) return SO;
    if (isAnyUnclear) return CANNOT_BE_SAID;
    return Verdict(condition->Kind == ONE_OF ? FALSE : condition->Kind == NOT_OF ? isAnyNotSo : !isAnyNotSo);
}

/* The parts that the query for the service had, it has looked at itself. */
static BOOL IsMet(const CONDITION *condition, WBEM_OBJECT *object)
{
    const CONDITION *part;
    if (!condition->HasLike) return TRUE;
    if (condition->Kind != ALL_OF) return Evaluate(condition, object) == SO;
    for (part = condition->Parts; part != NULL; part = part->NextPart) if (!IsMet(part, object)) return FALSE;
    return TRUE;
}

BOOL IsAnswer(const LIKE_QUERY *query, WBEM_OBJECT *object) { return query->Where == NULL || IsMet(query->Where, object); }
