/*===========================================================================
  exmsi_condition.c -- Windows Installer's conditions, evaluated with only a
                       part of the properties known.

  A package's launch conditions are expressions over properties:
      Installed OR (VersionNT >= 501 AND ServicePackLevel >= 2)
  exmsi_analysis.c asks what they say on one Windows and on another, before the
  installation begins. At that time only the properties about Windows are
  known. What others will be -- a search for some program's files sets one,
  somebody gives one on the command line -- nobody can say yet. So there are
  three answers: true, false, and unknown, which spreads as far as it matters:
  "false AND unknown" is false, "true AND unknown" unknown.

  THE LANGUAGE (Windows Installer SDK, "Conditional Statement Syntax"; the
  details as in Windows Installer 4.5's own parser, CMsiParser::Lex and
  ::Evaluate, and compared with it over twenty thousand conditions by
  test/packageversiontest.c)
    values       501, -1, "text"; a property by its name; %VARIABLE; and the
                 states of components and features: $name ?name &name !name
    comparisons  = <> < > <= >=, and for parts of a text or of a number
                 >< (contains; has bits in common)
                 << (begins with; the number without its low 16 bits is)
                 >> (ends with; the low 16 bits are)
                 each with ~ in front for texts without regard to case
    logic        NOT, AND, OR, XOR, EQV, IMP, in this order, and parentheses

    A property is a text, an empty one when it is not set, and also a number
    when it consists of digits. A text in quotation marks never is a number, a
    number written in the condition never a text. So
      - two numbers are compared as numbers of 64 bits: VersionNT>=501;
      - else, two texts as texts: VersionNT="501" is true, VersionNT="0501" not;
      - a number of the condition and something that is only a text differ,
        and that is all: UNSET<>5 is true, UNSET<5 false, 501="501" false.
    A value alone is true when its text is not empty, or its number not 0.

  Windows Installer refuses a package when a launch condition is false, not
  when it cannot read one (LaunchConditions in msi.dll). So what is no condition
  is "unknown" here, too.

  No memory but the stack; of Windows only its comparison of texts.
===========================================================================*/
#include "exmsi_private.h"

__declspec(dllimport) INT WINAPI lstrcmpW(LPCWSTR first, LPCWSTR second);
__declspec(dllimport) INT WINAPI lstrcmpiW(LPCWSTR first, LPCWSTR second);

#define EXM_VALUE_CAPACITY      64u              /* a longer text of a condition is as good as unknown */
#define EXM_NESTING_LIMIT       32u              /* parentheses within parentheses, and NOTs */
#define EXM_LARGEST_NUMBER      0x7FFFFFFFFFFFFFFFLL
#define EXM_NO_NUMBER           (-2147483647L - 1)     /* with this value Windows Installer marks what is no number */

typedef enum _EXM_TOKEN {
    ExmTokenEnd, ExmTokenError, ExmTokenOpen, ExmTokenClose, ExmTokenValue, ExmTokenComparison,
    ExmTokenNot, ExmTokenAnd, ExmTokenOr, ExmTokenXor, ExmTokenEqv, ExmTokenImp
} EXM_TOKEN;

typedef enum _EXM_COMPARISON {
    ExmEqual, ExmUnequal, ExmLess, ExmGreater, ExmLessOrEqual, ExmGreaterOrEqual, ExmContains, ExmBegins, ExmEnds
} EXM_COMPARISON;

typedef struct _EXM_VALUE {
    BOOL     IsKnown;
    BOOL     IsNumber;                           /* a property may be a number and a text */
    LONGLONG Number;
    WCHAR    Text[EXM_VALUE_CAPACITY];           /* empty: a number of the condition, or not set */
} EXM_VALUE;

typedef struct _EXM_CONDITION {
    const WCHAR        *Next;                    /* what has not been read yet */
    EXM_PROPERTY_LOOKUP LookUp;
    void               *Context;
    ULONG               Nesting;
    EXM_TOKEN           Token;                   /* the current one, and what belongs to it */
    EXM_VALUE           Value;
    EXM_COMPARISON      Comparison;
    BOOL                IgnoresCase;
} EXM_CONDITION;

/*---------------------------------------------------------------------------
  Characters and numbers.
---------------------------------------------------------------------------*/
static BOOL ExmIsDigit(WCHAR character)
{
    return character >= '0' && character <= '9';
}

static BOOL ExmIsNameCharacter(WCHAR character)
{
    WCHAR low = character & 0xFFu;               /* all that Windows Installer looks at (IsValidIdentifierChar) */
    return ExmIsDigit(low) || low == '_' || low == '.' || (low >= 'A' && low <= 'Z') || (low >= 'a' && low <= 'z');
}

static WCHAR ExmUpperCase(WCHAR character)
{
    return character >= 'a' && character <= 'z' ? (WCHAR)(character - 'a' + 'A') : character;
}

/* A whole text as a number: an optional minus and digits. */
static BOOL ExmTextNumber(const WCHAR *text, LONGLONG *number)
{
    BOOL     isNegative = *text == '-';
    LONGLONG value = 0;

    if (isNegative) text++;
    if (*text == 0) return FALSE;
    for (; *text != 0; text++) {
        if (!ExmIsDigit(*text) || value > (EXM_LARGEST_NUMBER - 9) / 10) return FALSE;
        value = value * 10 + (*text - '0');
    }
    *number = isNegative ? -value : value;
    return TRUE;
}

/*---------------------------------------------------------------------------
  Words.
---------------------------------------------------------------------------*/

/* `length` characters as a text; FALSE when there are too many. */
static BOOL ExmTakeText(EXM_VALUE *value, const WCHAR *text, ULONG length)
{
    ULONG i;
    value->Text[0] = 0;
    if (length >= EXM_VALUE_CAPACITY) return FALSE;
    for (i = 0; i < length; i++) value->Text[i] = text[i];
    value->Text[length] = 0;
    return TRUE;
}

static EXM_TOKEN ExmKeyword(const WCHAR *word, ULONG length)
{
    static const struct { const char *Word; EXM_TOKEN Token; } kKeywords[] = {
        { "NOT", ExmTokenNot }, { "AND", ExmTokenAnd }, { "OR", ExmTokenOr },
        { "XOR", ExmTokenXor }, { "EQV", ExmTokenEqv }, { "IMP", ExmTokenImp }
    };
    ULONG i, k;
    for (i = 0; i < sizeof(kKeywords) / sizeof(kKeywords[0]); i++) {
        for (k = 0; k < length && kKeywords[i].Word[k] != 0 && ExmUpperCase(word[k]) == (WCHAR)kKeywords[i].Word[k]; k++) { }
        if (k == length && kKeywords[i].Word[k] == 0) return kKeywords[i].Token;
    }
    return ExmTokenValue;
}

static EXM_TOKEN ExmReadComparison(EXM_CONDITION *condition)
{
    const WCHAR *text = condition->Next;
    WCHAR first, second;

    condition->IgnoresCase = *text == '~';
    if (condition->IgnoresCase) text++;
    first = *text;
    if (first == 0) return ExmTokenError;
    second = *++text;
    if (first == '=') {
        condition->Comparison = ExmEqual;
    } else if (first == '<') {
        condition->Comparison = second == '=' ? ExmLessOrEqual : second == '>' ? ExmUnequal : second == '<' ? ExmBegins : ExmLess;
        if (condition->Comparison != ExmLess) text++;
    } else if (first == '>') {
        condition->Comparison = second == '=' ? ExmGreaterOrEqual : second == '<' ? ExmContains : second == '>' ? ExmEnds : ExmGreater;
        if (condition->Comparison != ExmGreater) text++;
    } else {
        return ExmTokenError;
    }
    condition->Next = text;
    return ExmTokenComparison;
}

static EXM_TOKEN ExmReadToken(EXM_CONDITION *condition)
{
    EXM_VALUE   *value = &condition->Value;
    const WCHAR *text = condition->Next, *begin;
    WCHAR        first;
    EXM_TOKEN    token;
    ULONG        length;

    while (*text == ' ' || *text == '\t') text++;
    begin = text;
    first = *text;
    condition->Next = text;
    value->IsKnown = TRUE;
    value->IsNumber = FALSE;
    value->Number = 0;
    value->Text[0] = 0;

    if (first == 0) return ExmTokenEnd;
    if (first == '(' || first == ')') {
        condition->Next = text + 1;
        return first == '(' ? ExmTokenOpen : ExmTokenClose;
    }
    if (first == '=' || first == '<' || first == '>' || first == '~') return ExmReadComparison(condition);
    if (first == '"') {
        for (text++; *text != 0 && *text != '"'; text++) { }
        if (*text == 0) return ExmTokenError;
        condition->Next = text + 1;
        value->IsKnown = ExmTakeText(value, begin + 1, (ULONG)(text - begin) - 1);
        return ExmTokenValue;
    }
    if (ExmIsDigit(first) || first == '-') {
        for (text++; ExmIsDigit(*text); text++) { }
        condition->Next = text;
        if (!ExmTakeText(value, begin, (ULONG)(text - begin)) || !ExmTextNumber(value->Text, &value->Number)) return ExmTokenError;
        value->IsNumber = value->Number != EXM_NO_NUMBER;
        value->Text[0] = 0;
        return ExmTokenValue;
    }
    if (first == '%' || first == '$' || first == '?' || first == '&' || first == '!') text++;
    for (length = 0; ExmIsNameCharacter(text[length]); length++) { }
    if (length == 0) return ExmTokenError;
    condition->Next = text + length;
    if (text != begin) {                                   /* a variable, a component, a feature */
        value->IsKnown = FALSE;
        return ExmTokenValue;
    }
    token = ExmKeyword(text, length);
    if (token != ExmTokenValue) return token;
    {
        WCHAR name[EXM_VALUE_CAPACITY];
        value->IsKnown = ExmTakeText(value, text, length);
        for (length = 0; value->Text[length] != 0; length++) name[length] = value->Text[length];
        name[length] = 0;
        value->Text[0] = 0;
        value->IsKnown = value->IsKnown && condition->LookUp(condition->Context, name, value->Text, EXM_VALUE_CAPACITY);
        /* Whether a property is a number is asked of its low 32 bits. */
        value->IsNumber = value->IsKnown && ExmTextNumber(value->Text, &value->Number) && (LONG)value->Number != EXM_NO_NUMBER;
    }
    return ExmTokenValue;
}

static void ExmNextToken(EXM_CONDITION *condition)
{
    if (condition->Token != ExmTokenError) condition->Token = ExmReadToken(condition);
}

/*---------------------------------------------------------------------------
  Comparisons.
---------------------------------------------------------------------------*/
static BOOL ExmCompareNumbers(LONGLONG left, LONGLONG right, EXM_COMPARISON comparison)
{
    switch (comparison) {
    case ExmEqual:          return left == right;
    case ExmUnequal:        return left != right;
    case ExmLess:           return left <  right;
    case ExmGreater:        return left >  right;
    case ExmLessOrEqual:    return left <= right;
    case ExmGreaterOrEqual: return left >= right;
    case ExmContains:       return (left & right) != 0;
    case ExmBegins:         return (left >> 16) == right;
    case ExmEnds:           return (left & 0xFFFF) == right;
    }
    return FALSE;
}

/* Does `text` go on with `part`? */
static BOOL ExmHasPart(const WCHAR *text, const WCHAR *part, BOOL ignoresCase)
{
    WCHAR piece[EXM_VALUE_CAPACITY];             /* as much of the text as the part is long */
    ULONG i;
    BOOL  isSame = TRUE;

    for (i = 0; part[i] != 0; i++) {
        if (text[i] == 0) return FALSE;
        piece[i] = text[i];
        if (piece[i] != part[i]) isSame = FALSE;
    }
    piece[i] = 0;
    return isSame || (ignoresCase && lstrcmpiW(piece, part) == 0);
}

static BOOL ExmCompareTexts(const WCHAR *left, const WCHAR *right, EXM_COMPARISON comparison, BOOL ignoresCase)
{
    ULONG leftLength = 0, rightLength = 0, first, last, i;

    while (left[leftLength] != 0) leftLength++;
    while (right[rightLength] != 0) rightLength++;
    if (comparison != ExmContains && comparison != ExmBegins && comparison != ExmEnds)
        return ExmCompareNumbers(ignoresCase ? lstrcmpiW(left, right) : lstrcmpW(left, right), 0, comparison);

    if (leftLength == 0 || rightLength > leftLength) return FALSE;         /* an empty text has no parts, not even an empty one */
    first = comparison == ExmEnds ? leftLength - rightLength : 0;
    last  = comparison == ExmBegins ? 0 : leftLength - rightLength;
    for (i = first; i <= last; i++) if (ExmHasPart(left + i, right, ignoresCase)) return TRUE;
    return FALSE;
}

/* A number of the condition: it has no text, and what is no number is not
   compared with it. */
static BOOL ExmIsOnlyNumber(const EXM_VALUE *value)
{
    return value->IsNumber && value->Text[0] == 0;
}

static EXM_TRUTH ExmCompareValues(const EXM_VALUE *left, const EXM_VALUE *right, EXM_COMPARISON comparison, BOOL ignoresCase)
{
    BOOL holds;
    if (!left->IsKnown || !right->IsKnown) return ExmUnknown;
    if (left->IsNumber && right->IsNumber)                     holds = ExmCompareNumbers(left->Number, right->Number, comparison);
    else if (ExmIsOnlyNumber(left) || ExmIsOnlyNumber(right))  holds = comparison == ExmUnequal;
    else                                                       holds = ExmCompareTexts(left->Text, right->Text, comparison, ignoresCase);
    return holds ? ExmTrue : ExmFalse;
}

/*---------------------------------------------------------------------------
  Logic. Each level takes the operators of its rank; the lowest rank is
  read first.
---------------------------------------------------------------------------*/
static EXM_TRUTH ExmNegate(EXM_TRUTH truth)
{
    return truth == ExmUnknown ? ExmUnknown : truth == ExmTrue ? ExmFalse : ExmTrue;
}

static EXM_TRUTH ExmCombine(EXM_TRUTH left, EXM_TOKEN operation, EXM_TRUTH right)
{
    switch (operation) {
    case ExmTokenAnd:
        if (left == ExmFalse || right == ExmFalse) return ExmFalse;
        return left == ExmTrue && right == ExmTrue ? ExmTrue : ExmUnknown;
    case ExmTokenOr:
        if (left == ExmTrue || right == ExmTrue) return ExmTrue;
        return left == ExmFalse && right == ExmFalse ? ExmFalse : ExmUnknown;
    case ExmTokenImp:                                      /* "if left, then right" */
        return ExmCombine(ExmNegate(left), ExmTokenOr, right);
    default:                                               /* XOR: they differ; EQV: they do not */
        if (left == ExmUnknown || right == ExmUnknown) return ExmUnknown;
        return (left != right) == (operation == ExmTokenXor) ? ExmTrue : ExmFalse;
    }
}

static EXM_TRUTH ExmEvaluateRank(EXM_CONDITION *condition, ULONG rank);

static void ExmCopyValue(EXM_VALUE *target, const EXM_VALUE *source)
{
    ULONG i;
    target->IsKnown  = source->IsKnown;
    target->IsNumber = source->IsNumber;
    target->Number   = source->Number;
    for (i = 0; i < EXM_VALUE_CAPACITY; i++) target->Text[i] = source->Text[i];
}

/* NOT, a condition in parentheses, a comparison, a value alone. */
static EXM_TRUTH ExmEvaluateTerm(EXM_CONDITION *condition)
{
    EXM_TRUTH truth = ExmUnknown;

    if (++condition->Nesting > EXM_NESTING_LIMIT) condition->Token = ExmTokenError;
    if (condition->Token == ExmTokenNot) {
        ExmNextToken(condition);
        truth = ExmNegate(ExmEvaluateTerm(condition));
    } else if (condition->Token == ExmTokenOpen) {
        ExmNextToken(condition);
        truth = ExmEvaluateRank(condition, 0);
        if (condition->Token != ExmTokenClose) condition->Token = ExmTokenError;
        ExmNextToken(condition);
    } else if (condition->Token == ExmTokenValue) {
        EXM_VALUE left;
        ExmCopyValue(&left, &condition->Value);
        ExmNextToken(condition);
        if (condition->Token == ExmTokenComparison) {
            EXM_COMPARISON comparison = condition->Comparison;
            BOOL ignoresCase = condition->IgnoresCase;
            ExmNextToken(condition);
            if (condition->Token != ExmTokenValue) condition->Token = ExmTokenError;
            else truth = ExmCompareValues(&left, &condition->Value, comparison, ignoresCase);
            ExmNextToken(condition);
        } else if (left.IsKnown) {
            truth = left.Text[0] != 0 || (left.IsNumber && left.Number != 0) ? ExmTrue : ExmFalse;
        }
    } else {
        condition->Token = ExmTokenError;
    }
    condition->Nesting--;
    return truth;
}

static EXM_TRUTH ExmEvaluateRank(EXM_CONDITION *condition, ULONG rank)
{
    static const EXM_TOKEN kRanks[] = { ExmTokenImp, ExmTokenEqv, ExmTokenXor, ExmTokenOr, ExmTokenAnd };
    EXM_TRUTH truth;

    if (rank == sizeof(kRanks) / sizeof(kRanks[0])) return ExmEvaluateTerm(condition);
    truth = ExmEvaluateRank(condition, rank + 1);
    while (condition->Token == kRanks[rank]) {
        ExmNextToken(condition);
        truth = ExmCombine(truth, kRanks[rank], ExmEvaluateRank(condition, rank + 1));
    }
    return truth;
}

EXM_TRUTH ExmEvaluateCondition(const WCHAR *text, EXM_PROPERTY_LOOKUP lookUp, void *context)
{
    EXM_CONDITION condition;
    EXM_TRUTH truth;

    condition.Next    = text;
    condition.LookUp  = lookUp;
    condition.Context = context;
    condition.Nesting = 0;
    condition.Token   = ExmTokenEnd;
    ExmNextToken(&condition);
    if (condition.Token == ExmTokenEnd) return ExmTrue;    /* an empty condition holds */
    truth = ExmEvaluateRank(&condition, 0);
    return condition.Token == ExmTokenEnd ? truth : ExmUnknown;       /* not understood */
}
