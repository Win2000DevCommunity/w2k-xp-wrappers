/*===========================================================================
  exwmiutils_query.c -- CLSID_WbemQuery: Windows XP's WQL query parser
  (IWbemQuery) for Windows 2000.

  IWbemQuery::Parse reads a WQL statement; GetAnalysis then hands out what a
  WMI provider needs to answer it:

    WMIQ_ANALYSIS_RPN_SEQUENCE   a SELECT as an SWbemRpnEncodedQuery: the
                                 selected properties, the classes, and the
                                 WHERE clause as tokens in reverse Polish
                                 order (Office's licensing provider builds
                                 its result sets from this)
    WMIQ_ANALYSIS_ASSOC_QUERY    an ASSOCIATORS OF / REFERENCES OF query as an
                                 SWbemAssocQueryInf
    WMIQ_ANALYSIS_QUERY_TEXT     a copy of the text
    WMIQ_ANALYSIS_RESERVED       the parse tree itself (opaque)

  Every analysis handed out is recorded in a process-wide registry, so
  IWbemQuery::FreeMemory can tell what a pointer is and free it the right
  way; an unknown pointer is refused (WBEM_E_NOT_FOUND).

  The grammar, the analyses and every result code follow Windows XP SP3
  wmiutils.dll 5.1.2600.5512 (see test/wmiutils_xp_reference.txt), including
  what XP does not support (WITHIN, array subscripts, hexadecimal numbers, AS
  aliases, UPDATE/INSERT) and its quirks, which are pointed out where they
  are kept. As on XP all query objects share one lock. The parse tree lives
  in a per-parse arena released as a whole, so no error path leaks.
===========================================================================*/
#include "exwmiutils_private.h"

/*---------------------------------------------------------------------------
  The analysis structures (wmiutils.idl).
---------------------------------------------------------------------------*/
typedef struct _SWbemQueryQualifiedName {
    ULONG    m_uVersion;
    ULONG    m_uTokenType;
    ULONG    m_uNameListSize;
    LPCWSTR *m_ppszNameList;
    BOOL     m_bArraysUsed;
    BOOL    *m_pbArrayElUsed;
    ULONG   *m_puArrayIndex;
} SWbemQueryQualifiedName;

typedef union _SWbemRpnConst {
    LPCWSTR   m_pszStrVal;
    BOOL      m_bBoolVal;
    LONG      m_lLongVal;
    ULONG     m_uLongVal;
    double    m_dblVal;
    LONGLONG  m_lVal64;
    ULONGLONG m_uVal64;
} SWbemRpnConst;

typedef struct _SWbemRpnQueryToken {
    ULONG                    m_uVersion;
    ULONG                    m_uTokenType;
    ULONG                    m_uSubexpressionShape;
    ULONG                    m_uOperator;
    SWbemQueryQualifiedName *m_pRightIdent;
    SWbemQueryQualifiedName *m_pLeftIdent;
    ULONG                    m_uConstApparentType;
    SWbemRpnConst            m_Const;
    ULONG                    m_uConst2ApparentType;
    SWbemRpnConst            m_Const2;
    LPCWSTR                  m_pszRightFunc;
    LPCWSTR                  m_pszLeftFunc;
} SWbemRpnQueryToken;

typedef struct _SWbemRpnEncodedQuery {
    ULONG                     m_uVersion;
    ULONG                     m_uTokenType;
    ULONGLONG                 m_uParsedFeatureMask;
    ULONG                     m_uDetectedArraySize;
    ULONG                    *m_puDetectedFeatures;
    ULONG                     m_uSelectListSize;
    SWbemQueryQualifiedName **m_ppSelectList;
    ULONG                     m_uFromTargetType;
    LPCWSTR                   m_pszOptionalFromPath;
    ULONG                     m_uFromListSize;
    LPCWSTR                  *m_ppszFromList;
    ULONG                     m_uWhereClauseSize;
    SWbemRpnQueryToken      **m_ppRpnWhereClause;
    double                    m_dblWithinPolling;
    double                    m_dblWithinWindow;
    ULONG                     m_uOrderByListSize;
    LPCWSTR                  *m_ppszOrderByList;
    ULONG                    *m_uOrderDirectionEl;
} SWbemRpnEncodedQuery;

typedef struct _SWbemAssocQueryInf {
    ULONG       m_uVersion;
    ULONG       m_uAnalysisType;
    ULONG       m_uFeatureMask;
    WU_UNKNOWN *m_pPath;                     /* an IWbemPath of the object path */
    LPWSTR      m_pszPath;
    LPWSTR      m_pszQueryText;
    LPWSTR      m_pszResultClass;
    LPWSTR      m_pszAssocClass;
    LPWSTR      m_pszRole;
    LPWSTR      m_pszResultRole;
    LPWSTR      m_pszRequiredQualifier;
    LPWSTR      m_pszRequiredAssocQualifier;
} SWbemAssocQueryInf;

/* GetAnalysis types (tag_WMIQ_ANALYSIS_TYPE). */
#define WMIQ_ANALYSIS_RPN_SEQUENCE        0x1
#define WMIQ_ANALYSIS_ASSOC_QUERY         0x2
#define WMIQ_ANALYSIS_QUERY_TEXT          0x4
#define WMIQ_ANALYSIS_RESERVED            0x8000000

/* RPN token types, operators, sub-expression shapes, FROM target types. */
#define WMIQ_RPN_TOKEN_EXPRESSION         1
#define WMIQ_RPN_TOKEN_AND                2
#define WMIQ_RPN_TOKEN_OR                 3
#define WMIQ_RPN_TOKEN_NOT                4
#define WMIQ_RPN_OP_UNDEFINED             0
#define WMIQ_RPN_OP_EQ                    1
#define WMIQ_RPN_OP_NE                    2
#define WMIQ_RPN_OP_GE                    3
#define WMIQ_RPN_OP_LE                    4
#define WMIQ_RPN_OP_LT                    5
#define WMIQ_RPN_OP_GT                    6
#define WMIQ_RPN_OP_LIKE                  7
#define WMIQ_RPN_OP_ISA                   8
#define WMIQ_RPN_OP_ISNULL                10
#define WMIQ_RPN_OP_ISNOTNULL             11
#define WMIQ_RPN_LEFT_PROPERTY_NAME       0x1
#define WMIQ_RPN_RIGHT_PROPERTY_NAME      0x2
#define WMIQ_RPN_CONST2                   0x4
#define WMIQ_RPN_CONST                    0x8
#define WMIQ_RPN_RELOP                    0x10
#define WMIQ_RPN_LEFT_FUNCTION            0x20
#define WMIQ_RPN_RIGHT_FUNCTION           0x40
#define WMIQ_RPN_FROM_UNARY               0x1
#define WMIQ_RPN_FROM_PATH                0x2
#define WMIQ_RPN_FROM_CLASS_LIST          0x4
#define WMIQ_RPN_FROM_MULTIPLE            0x8

/* Parsed-feature bits (tag_WMIQ_RPNQ_FEATURE). */
#define WMIQ_RPNF_WHERE_CLAUSE_PRESENT    0x1
#define WMIQ_RPNF_QUERY_IS_CONJUNCTIVE    0x2
#define WMIQ_RPNF_QUERY_IS_DISJUNCTIVE    0x4
#define WMIQ_RPNF_PROJECTION              0x8
#define WMIQ_RPNF_FEATURE_SELECT_STAR     0x10
#define WMIQ_RPNF_EQUALITY_TESTS_ONLY     0x20
#define WMIQ_RPNF_COUNT_STAR              0x40
#define WMIQ_RPNF_QUALIFIED_NAMES_USED    0x80
#define WMIQ_RPNF_SYSPROP_CLASS_USED      0x100
#define WMIQ_RPNF_PROP_TO_PROP_TESTS      0x200
#define WMIQ_RPNF_ORDER_BY                0x400
#define WMIQ_RPNF_ISA_USED                0x800
#define WMIQ_RPNF_GROUP_BY_HAVING         0x1000

/* Association query feature bits (tag_WMIQ_ASSOCQ_FLAGS). */
#define WMIQ_ASSOCQ_ASSOCIATORS           0x1
#define WMIQ_ASSOCQ_REFERENCES            0x2
#define WMIQ_ASSOCQ_RESULTCLASS           0x4
#define WMIQ_ASSOCQ_ASSOCCLASS            0x8
#define WMIQ_ASSOCQ_ROLE                  0x10
#define WMIQ_ASSOCQ_RESULTROLE            0x20
#define WMIQ_ASSOCQ_REQUIREDQUALIFIER     0x40
#define WMIQ_ASSOCQ_REQUIREDASSOCQUALIFIER 0x80
#define WMIQ_ASSOCQ_CLASSDEFSONLY         0x100
#define WMIQ_ASSOCQ_KEYSONLY              0x200
#define WMIQ_ASSOCQ_SCHEMAONLY            0x400
#define WMIQ_ASSOCQ_CLASSREFSONLY         0x800

/*---------------------------------------------------------------------------
  The interface (wmiutils.idl order, plus the eleventh slot of XP's table).
---------------------------------------------------------------------------*/
typedef struct _WU_QUERY WU_QUERY;
typedef struct _WU_QUERY_VTBL {
    HRESULT (WINAPI *QueryInterface)(WU_QUERY *self, WU_REFGUID iid, void **object);
    ULONG   (WINAPI *AddRef)(WU_QUERY *self);
    ULONG   (WINAPI *Release)(WU_QUERY *self);
    HRESULT (WINAPI *Empty)(WU_QUERY *self);
    HRESULT (WINAPI *SetLanguageFeatures)(WU_QUERY *self, ULONG flags, ULONG count, ULONG *features);
    HRESULT (WINAPI *TestLanguageFeatures)(WU_QUERY *self, ULONG flags, ULONG *count, ULONG *features);
    HRESULT (WINAPI *Parse)(WU_QUERY *self, LPCWSTR language, LPCWSTR query, ULONG flags);
    HRESULT (WINAPI *GetAnalysis)(WU_QUERY *self, ULONG type, ULONG flags, void **analysis);
    HRESULT (WINAPI *FreeMemory)(WU_QUERY *self, void *memory);
    HRESULT (WINAPI *GetQueryInfo)(WU_QUERY *self, ULONG type, ULONG info, ULONG size, void *buffer);
    HRESULT (WINAPI *Reserved)(WU_QUERY *self, void *argument);
} WU_QUERY_VTBL;

/*===========================================================================
  The parse tree. All of it is allocated from the parse's arena.
===========================================================================*/
typedef struct _WQL_ARENA_BLOCK { struct _WQL_ARENA_BLOCK *next; } WQL_ARENA_BLOCK;

typedef struct _WQL_LIST {                     /* an arena-backed pointer list */
    ULONG  count;
    ULONG  capacity;
    void **items;
} WQL_LIST;

typedef struct _WQL_NAME_PART {                /* one part of a dotted name */
    WCHAR *name;
    BOOL   arrayElementUsed;                   /* never set: XP's lexer has no '[' token */
    ULONG  arrayIndex;
} WQL_NAME_PART;

typedef struct _WQL_QUALIFIED_NAME { WQL_LIST parts; } WQL_QUALIFIED_NAME;

/* Column reference flags (XP's WQL_FLAG_*). */
#define WQL_FLAG_TABLE         0x2
#define WQL_FLAG_ASTERISK      0x4
#define WQL_FLAG_CONST         0x40
#define WQL_FLAG_COLUMN        0x80
#define WQL_FLAG_COMPLEX_NAME  0x100
#define WQL_FLAG_FUNCTIONIZED  0x200
#define WQL_FLAG_ARRAY_REF     0x400
#define WQL_FLAG_UPPER         0x800
#define WQL_FLAG_LOWER         0x1000
#define WQL_FLAG_CONST_RANGE   0x4000
#define WQL_FLAG_SORT_ASC      0x8000
#define WQL_FLAG_SORT_DESC     0x10000

typedef struct _WQL_COLUMN_REF {               /* a selected or sorted column */
    WCHAR              *columnName;
    WCHAR              *tableName;
    ULONG               arrayIndex;
    ULONG               flags;
    WQL_QUALIFIED_NAME *qualifiedName;
} WQL_COLUMN_REF;

typedef struct _WQL_CONSTANT {                 /* a typed literal */
    VARTYPE type;                              /* VT_NULL I4 UI4 I8 UI8 R8 LPWSTR */
    union { LONG i4; ULONG ui4; LONGLONG i8; ULONGLONG ui8; double r8; WCHAR *string; } value;
} WQL_CONSTANT;

typedef struct _WQL_TYPED_EXPR {               /* one comparison of a WHERE clause */
    WCHAR              *leftTable, *leftColumn;
    ULONG               relOperator;           /* a WQL token */
    WQL_CONSTANT       *constant, *constant2;  /* constant2: BETWEEN's upper bound */
    WCHAR              *rightTable, *rightColumn;
    WCHAR              *leftFunction;          /* UPPER/LOWER/DATEPART on the left    */
    WCHAR              *rightFunction;         /* ... on a right-hand column          */
    WCHAR              *constantFunction;      /* ... on the constant                 */
    ULONG               leftArrayIndex, rightArrayIndex;
    WQL_QUALIFIED_NAME *leftComplexName, *rightComplexName;   /* three or more parts */
    ULONG               leftFlags, rightFlags;
    WQL_LIST           *constantList;          /* IN (constant, ...) */
} WQL_TYPED_EXPR;

typedef struct _WQL_EXPR {                     /* a WHERE / ON / HAVING tree node */
    ULONG             kind;                    /* WQL_TOK_AND / OR / NOT / TYPED_EXPR */
    struct _WQL_EXPR *left, *right;
    WQL_TYPED_EXPR   *typed;
} WQL_EXPR;

#define WQL_FROM_TABLE       1                 /* FROM Class                     */
#define WQL_FROM_TABLE_LIST  2                 /* FROM A, B (SQL-89 join)        */
#define WQL_FROM_JOIN        3                 /* FROM A JOIN B ON ... (SQL-92)  */
#define WQL_FROM_SCOPE       4                 /* FROM [namespace] Class | {A, B} */

typedef struct _WQL_FROM {
    ULONG    kind;
    WQL_LIST tables;                           /* WCHAR*: TABLE (1), TABLE_LIST (n) */
    WCHAR   *scopePath;                        /* WQL_FROM_SCOPE                    */
    WQL_LIST scopeClasses;
} WQL_FROM;

#define WQL_QUERY_NONE    0
#define WQL_QUERY_SELECT  1
#define WQL_QUERY_DELETE  3
#define WQL_QUERY_ASSOC   5

typedef struct _WQL_ROOT {                     /* what WMIQ_ANALYSIS_RESERVED returns */
    ULONG               queryType;
    WQL_LIST           *selectColumns;         /* the outer SELECT's */
    WQL_FROM           *selectFrom;
    WQL_EXPR           *selectWhere;           /* NULL without WHERE */
    BOOL                selectWherePresent;
    SWbemAssocQueryInf *assocInfo;             /* ASSOCIATORS / REFERENCES OF */
} WQL_ROOT;

/*===========================================================================
  WQL tokens (XP's numbering, kept for traceability).
===========================================================================*/
enum {
    WQL_TOK_EOF = 0, WQL_TOK_ERROR = 1,
    WQL_TOK_SELECT = 0x100, WQL_TOK_ALL = 0x101, WQL_TOK_DISTINCT = 0x102, WQL_TOK_ASTERISK = 0x104,
    WQL_TOK_COUNT = 0x105, WQL_TOK_COMMA = 0x106, WQL_TOK_OPEN_PAREN = 0x107, WQL_TOK_CLOSE_PAREN = 0x108,
    WQL_TOK_IDENT = 0x109, WQL_TOK_DOT = 0x10A, WQL_TOK_FROM = 0x10B, WQL_TOK_AS = 0x10C,
    WQL_TOK_INNER = 0x10D, WQL_TOK_FULL = 0x10E, WQL_TOK_LEFT = 0x10F, WQL_TOK_RIGHT = 0x110,
    WQL_TOK_OUTER = 0x111, WQL_TOK_JOIN = 0x112, WQL_TOK_ON = 0x113, WQL_TOK_WHERE = 0x114,
    WQL_TOK_GROUP = 0x115, WQL_TOK_BY = 0x116, WQL_TOK_HAVING = 0x117, WQL_TOK_ORDER = 0x118,
    WQL_TOK_OR = 0x119, WQL_TOK_AND = 0x11A, WQL_TOK_NOT = 0x11B,
    WQL_TOK_LE = 0x11C, WQL_TOK_LT = 0x11D, WQL_TOK_GE = 0x11E, WQL_TOK_GT = 0x11F,
    WQL_TOK_EQ = 0x120, WQL_TOK_NE = 0x121, WQL_TOK_LIKE = 0x122, WQL_TOK_IS = 0x123,
    WQL_TOK_BETWEEN = 0x126, WQL_TOK_QSTRING = 0x127, WQL_TOK_INT = 0x128, WQL_TOK_REAL = 0x129,
    WQL_TOK_NULL = 0x12B, WQL_TOK_CLOSE_BRACKET = 0x12D, WQL_TOK_ISA = 0x12E,
    WQL_TOK_UPPER = 0x137, WQL_TOK_LOWER = 0x138, WQL_TOK_DATEPART = 0x139, WQL_TOK_QUALIFIER = 0x13A,
    WQL_TOK_ISNULL = 0x13B, WQL_TOK_IN = 0x13C, WQL_TOK_NOT_LIKE = 0x13D, WQL_TOK_NOT_BETWEEN = 0x140,
    WQL_TOK_NOT_NULL = 0x141, WQL_TOK_NOT_IN = 0x142, WQL_TOK_TYPED_EXPR = 0x144,
    WQL_TOK_IN_SUBSELECT = 0x145, WQL_TOK_NOT_IN_SUBSELECT = 0x146, WQL_TOK_IN_CONST_LIST = 0x147,
    WQL_TOK_NOT_IN_CONST_LIST = 0x148, WQL_TOK_ASC = 0x149, WQL_TOK_DESC = 0x14A,
    WQL_TOK_OPEN_BRACE = 0x14F, WQL_TOK_CLOSE_BRACE = 0x150, WQL_TOK_BRACKETED = 0x151,
    WQL_TOK_INSERT = 0x152, WQL_TOK_UPDATE = 0x153, WQL_TOK_DELETE = 0x154,
    WQL_TOK_ASSOCIATORS = 0x155, WQL_TOK_REFERENCES = 0x156, WQL_TOK_THIS = 0x157, WQL_TOK_HEX_INT = 0x159
};

/* Keywords, in XP's table order. XP finds them by binary search with its
   case-insensitive comparison; "__QUALIFIER" and "__THIS" are out of that
   order (underscore sorts before letters), so XP never finds them and they
   stay identifiers -- the same search over the same table keeps that. */
typedef struct _WQL_KEYWORD { const char *text; ULONG token; } WQL_KEYWORD;
static const WQL_KEYWORD kWqlKeywords[] = {
    { "ALL", WQL_TOK_ALL }, { "AND", WQL_TOK_AND }, { "AS", WQL_TOK_AS }, { "ASC", WQL_TOK_ASC },
    { "ASSOCIATORS", WQL_TOK_ASSOCIATORS }, { "BETWEEN", WQL_TOK_BETWEEN }, { "BY", WQL_TOK_BY },
    { "COUNT", WQL_TOK_COUNT }, { "DATEPART", WQL_TOK_DATEPART }, { "DELETE", WQL_TOK_DELETE },
    { "DESC", WQL_TOK_DESC }, { "DISTINCT", WQL_TOK_DISTINCT }, { "FROM", WQL_TOK_FROM },
    { "FULL", WQL_TOK_FULL }, { "GROUP", WQL_TOK_GROUP }, { "HAVING", WQL_TOK_HAVING }, { "IN", WQL_TOK_IN },
    { "INNER", WQL_TOK_INNER }, { "INSERT", WQL_TOK_INSERT }, { "IS", WQL_TOK_IS }, { "ISA", WQL_TOK_ISA },
    { "ISNULL", WQL_TOK_ISNULL }, { "JOIN", WQL_TOK_JOIN }, { "LEFT", WQL_TOK_LEFT }, { "LIKE", WQL_TOK_LIKE },
    { "LOWER", WQL_TOK_LOWER }, { "NOT", WQL_TOK_NOT }, { "NULL", WQL_TOK_NULL }, { "ON", WQL_TOK_ON },
    { "OR", WQL_TOK_OR }, { "ORDER", WQL_TOK_ORDER }, { "OUTER", WQL_TOK_OUTER },
    { "__QUALIFIER", WQL_TOK_QUALIFIER }, { "REFERENCES", WQL_TOK_REFERENCES }, { "RIGHT", WQL_TOK_RIGHT },
    { "SELECT", WQL_TOK_SELECT }, { "__THIS", WQL_TOK_THIS }, { "UPDATE", WQL_TOK_UPDATE },
    { "UPPER", WQL_TOK_UPPER }, { "WHERE", WQL_TOK_WHERE }
};

/* DATEPART's parts, in XP's table order (also searched as XP does: "MM"
   and "MONTH" are out of order there). The values are XP's part tokens. */
static const WQL_KEYWORD kDateParts[] = {
    { "DAY", 0x130 }, { "DD", 0x130 }, { "HH", 0x133 }, { "HOUR", 0x133 }, { "MI", 0x134 },
    { "MILLISECOND", 0x136 }, { "MINUTE", 0x134 }, { "MONTH", 0x131 }, { "MM", 0x131 }, { "MS", 0x136 },
    { "YEAR", 0x132 }, { "YY", 0x132 }
};

/* XP's case-insensitive comparison of a wide text with an ASCII keyword. */
static int CompareWithKeyword(const WCHAR *text, const char *keyword)
{
    WCHAR wide[24];
    unsigned int i;
    for (i = 0; keyword[i] != 0 && i < 23; i++) wide[i] = (WCHAR)(unsigned char)keyword[i];
    wide[i] = 0;
    return WuStrCompareNoCase(text, wide);
}

/* XP's binary search over one of the tables above; 0 when not found. */
static ULONG SearchKeywordTable(const WQL_KEYWORD *table, int count, const WCHAR *text)
{
    int low = 0, high = count - 1;
    do {
        int middle = (low + high) / 2;
        int comparison = CompareWithKeyword(text, table[middle].text);
        if (comparison < 0)       high = middle - 1;
        else if (comparison == 0) return table[middle].token;
        else                      low = middle + 1;
    } while (low <= high);
    return 0;
}

/*===========================================================================
  Process-wide state: the lock all query objects share, and the registry of
  analyses handed out (for FreeMemory).
===========================================================================*/
#define ANALYSIS_KIND_RPN   1
#define ANALYSIS_KIND_ASSOC 2                  /* owned by the parse tree: only forgotten */
#define ANALYSIS_KIND_TEXT  4

typedef struct _WU_ANALYSIS_RECORD { ULONG kind; void *memory; } WU_ANALYSIS_RECORD;

static WU_CRITICAL_SECTION g_queryLock;
static WU_CRITICAL_SECTION g_registryLock;
static WU_POINTER_ARRAY    g_analysisRegistry;  /* WU_ANALYSIS_RECORD* */

void WuQueryProcessAttach(void)
{
    InitializeCriticalSection(&g_queryLock);
    InitializeCriticalSection(&g_registryLock);
    WuArrayInit(&g_analysisRegistry);
}

void WuQueryProcessDetach(void)
{
    WuArrayFree(&g_analysisRegistry);
    DeleteCriticalSection(&g_registryLock);
    DeleteCriticalSection(&g_queryLock);
}

static BOOL RegisterAnalysis(ULONG kind, void *memory)
{
    WU_ANALYSIS_RECORD *record = (WU_ANALYSIS_RECORD *)WuAlloc(sizeof(*record));
    BOOL ok;
    if (record == NULL) return FALSE;
    record->kind = kind;
    record->memory = memory;
    EnterCriticalSection(&g_registryLock);
    ok = WuArrayAppend(&g_analysisRegistry, record);
    LeaveCriticalSection(&g_registryLock);
    if (!ok) WuFree(record);
    return ok;
}

/*===========================================================================
  The arena.
===========================================================================*/
typedef struct _WQL_ARENA { WQL_ARENA_BLOCK *blocks; } WQL_ARENA;

static void *ArenaAlloc(WQL_ARENA *arena, SIZE_T bytes)
{
    WQL_ARENA_BLOCK *block = (WQL_ARENA_BLOCK *)WuAllocZero(sizeof(WQL_ARENA_BLOCK) + 8 + bytes);
    if (block == NULL) return NULL;
    block->next = arena->blocks;
    arena->blocks = block;
    return (BYTE *)block + sizeof(WQL_ARENA_BLOCK) + 8;     /* 8-byte aligned payload */
}

static void ArenaFreeAll(WQL_ARENA *arena)
{
    while (arena->blocks != NULL) {
        WQL_ARENA_BLOCK *next = arena->blocks->next;
        WuFree(arena->blocks);
        arena->blocks = next;
    }
}

static WCHAR *ArenaStrDup(WQL_ARENA *arena, const WCHAR *text)
{
    ULONG length;
    WCHAR *copy;
    if (text == NULL) return NULL;
    length = WuStrLen(text);
    copy = (WCHAR *)ArenaAlloc(arena, (length + 1) * sizeof(WCHAR));
    if (copy != NULL) WuStrCopy(copy, text);
    return copy;
}

static BOOL ListAppend(WQL_ARENA *arena, WQL_LIST *list, void *item)
{
    if (list->count == list->capacity) {
        ULONG newCapacity = list->capacity * 2 + 4, i;
        void **items = (void **)ArenaAlloc(arena, newCapacity * sizeof(void *));
        if (items == NULL) return FALSE;
        for (i = 0; i < list->count; i++) items[i] = list->items[i];
        list->items = items;                   /* the old table stays in the arena */
        list->capacity = newCapacity;
    }
    list->items[list->count++] = item;
    return TRUE;
}

/*===========================================================================
  The WQL lexer: the token rules of XP's WQL table.
===========================================================================*/
typedef struct _WQL_LEXER {
    const WCHAR *cursor;
    BOOL         passedEnd;
    WCHAR       *text;                 /* the token text (WuAlloc'd, grows) */
    ULONG        length, capacity;
    BOOL         outOfMemory;
} WQL_LEXER;

static void LexerAccept(WQL_LEXER *lexer, WCHAR character)
{
    if (lexer->length + 2 > lexer->capacity) {
        ULONG newCapacity = lexer->capacity * 2 + 64, i;
        WCHAR *text = (WCHAR *)WuAlloc(newCapacity * sizeof(WCHAR));
        if (text == NULL) { lexer->outOfMemory = TRUE; return; }
        for (i = 0; i < lexer->length; i++) text[i] = lexer->text[i];
        WuFree(lexer->text);
        lexer->text = text;
        lexer->capacity = newCapacity;
    }
    lexer->text[lexer->length++] = character;
    lexer->text[lexer->length] = 0;
}

static WCHAR LexerRead(WQL_LEXER *lexer)
{
    WCHAR character = *lexer->cursor++;
    if (character == 0) lexer->passedEnd = TRUE;
    return character;
}

static void LexerUnread(WQL_LEXER *lexer)
{
    lexer->cursor--;
    lexer->passedEnd = FALSE;
}

static BOOL IsWqlIdentStart(WCHAR c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' || (c >= 0x80 && c <= 0xFFFD);
}
static BOOL IsWqlDigit(WCHAR c) { return c >= '0' && c <= '9'; }

/* Reading after the text's terminator is an error token. */
#define LEX_READ(var) do { if (lexer->passedEnd) return WQL_TOK_ERROR; (var) = LexerRead(lexer); } while (0)

/* Digits already accepted: more digits; ".", "E" or "e" make a real number,
   "x" or "X" a hexadecimal integer (of decimal digits only, as XP's table). */
static ULONG LexNumber(WQL_LEXER *lexer)
{
    WCHAR c;
    for (;;) {
        LEX_READ(c);
        if (IsWqlDigit(c)) { LexerAccept(lexer, c); continue; }
        if (c == '.' || c == 'E' || c == 'e') {
            LexerAccept(lexer, c);
            for (;;) {
                LEX_READ(c);
                if (IsWqlDigit(c) || c == 'E' || c == 'e' || c == '+' || c == '-') { LexerAccept(lexer, c); continue; }
                LexerUnread(lexer);
                return WQL_TOK_REAL;
            }
        }
        if (c == 'x' || c == 'X') {
            LexerAccept(lexer, c);
            for (;;) {
                LEX_READ(c);
                if (IsWqlDigit(c)) { LexerAccept(lexer, c); continue; }
                LexerUnread(lexer);
                return WQL_TOK_HEX_INT;
            }
        }
        LexerUnread(lexer);
        return WQL_TOK_INT;
    }
}

/* A quoted string, the opening quote consumed: a backslash takes the next
   character literally; a line break is an error. */
static ULONG LexString(WQL_LEXER *lexer, WCHAR quote)
{
    WCHAR c;
    for (;;) {
        LEX_READ(c);
        if (c == '\n' || c == '\r') { LexerAccept(lexer, c); return WQL_TOK_ERROR; }
        if (c == quote) return WQL_TOK_QSTRING;
        if (c == '\\') LEX_READ(c);
        LexerAccept(lexer, c);
    }
}

static ULONG LexNext(WQL_LEXER *lexer)
{
    WCHAR c;
    lexer->length = 0;
    if (lexer->text != NULL) lexer->text[0] = 0;
    lexer->passedEnd = FALSE;
    for (;;) {
        LEX_READ(c);
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') continue;     /* white space separates */
        break;
    }
    if (IsWqlIdentStart(c)) {
        LexerAccept(lexer, c);
        for (;;) {
            LEX_READ(c);
            if (!IsWqlIdentStart(c) && !IsWqlDigit(c)) { LexerUnread(lexer); return WQL_TOK_IDENT; }
            LexerAccept(lexer, c);
        }
    }
    if (IsWqlDigit(c)) { LexerAccept(lexer, c); return LexNumber(lexer); }
    switch (c) {
    case 0:   return WQL_TOK_EOF;
    case '(': LexerAccept(lexer, c); return WQL_TOK_OPEN_PAREN;
    case ')': LexerAccept(lexer, c); return WQL_TOK_CLOSE_PAREN;
    case '*': LexerAccept(lexer, c); return WQL_TOK_ASTERISK;
    case '=': LexerAccept(lexer, c); return WQL_TOK_EQ;
    case ']': LexerAccept(lexer, c); return WQL_TOK_CLOSE_BRACKET;
    case '{': LexerAccept(lexer, c); return WQL_TOK_OPEN_BRACE;
    case '}': LexerAccept(lexer, c); return WQL_TOK_CLOSE_BRACE;
    case ',': LexerAccept(lexer, c); return WQL_TOK_COMMA;
    case '.':
        LexerAccept(lexer, c);
        LEX_READ(c);
        if (IsWqlDigit(c)) {                                  /* ".5": a real number */
            LexerAccept(lexer, c);
            for (;;) {
                LEX_READ(c);
                if (IsWqlDigit(c) || c == 'E' || c == 'e' || c == '+' || c == '-') { LexerAccept(lexer, c); continue; }
                LexerUnread(lexer);
                return WQL_TOK_REAL;
            }
        }
        LexerUnread(lexer);
        return WQL_TOK_DOT;
    case '[':                                                 /* [text]: a namespace scope */
        for (;;) {
            LEX_READ(c);
            if (c == ']') return WQL_TOK_BRACKETED;
            LexerAccept(lexer, c);
        }
    case '>':
        LexerAccept(lexer, c);
        LEX_READ(c);
        if (c == '=') { LexerAccept(lexer, c); return WQL_TOK_GE; }
        LexerUnread(lexer);
        return WQL_TOK_GT;
    case '<':
        LexerAccept(lexer, c);
        LEX_READ(c);
        if (c == '=') { LexerAccept(lexer, c); return WQL_TOK_LE; }
        if (c == '>') { LexerAccept(lexer, c); return WQL_TOK_NE; }
        LexerUnread(lexer);
        return WQL_TOK_LT;
    case '!':
        LexerAccept(lexer, c);
        LEX_READ(c);
        LexerAccept(lexer, c);
        return c == '=' ? WQL_TOK_NE : WQL_TOK_ERROR;
    case '"':  return LexString(lexer, '"');
    case '\'': return LexString(lexer, '\'');
    case '-':                                                 /* a sign, spaces allowed before the digits */
    case '+':
        if (c == '-') LexerAccept(lexer, c);
        for (;;) {
            LEX_READ(c);
            if (c == ' ') continue;
            LexerAccept(lexer, c);
            if (IsWqlDigit(c)) return LexNumber(lexer);
            return WQL_TOK_ERROR;
        }
    default:
        LexerAccept(lexer, c);
        return WQL_TOK_ERROR;
    }
}

/*===========================================================================
  The parser.
===========================================================================*/
typedef struct _WQL_PARSER {
    WQL_ARENA  arena;
    WQL_LEXER  lexer;
    WCHAR     *queryText;              /* the text given to Parse (WuAlloc'd) */
    ULONG      token;
    ULONG      featureMask;            /* WMIQ_RPNF_* seen while parsing */
    WQL_ROOT  *root;
} WQL_PARSER;

static const WCHAR *ParserText(const WQL_PARSER *parser)
{
    static const WCHAR kEmpty[] = { 0 };
    return parser->lexer.text != NULL ? parser->lexer.text : kEmpty;
}

/* Advance; FALSE on an error token. Identifiers that are keywords become
   the keyword's token. */
static BOOL Next(WQL_PARSER *parser)
{
    parser->token = LexNext(&parser->lexer);
    if (parser->token == WQL_TOK_ERROR) return FALSE;
    if (parser->token == WQL_TOK_IDENT) {
        ULONG keyword = SearchKeywordTable(kWqlKeywords, sizeof(kWqlKeywords) / sizeof(kWqlKeywords[0]),
                                           ParserText(parser));
        if (keyword != 0) parser->token = keyword;
    }
    return TRUE;
}

#define SYNTAX_ERROR  WBEM_E_INVALID_SYNTAX
#define NO_MEMORY     WBEM_E_OUT_OF_MEMORY
#define ALLOC(type)   ((type *)ArenaAlloc(&parser->arena, sizeof(type)))
#define DUP(text)     ArenaStrDup(&parser->arena, (text))

static BOOL IsConstantToken(ULONG token)
{
    return token == WQL_TOK_QSTRING || token == WQL_TOK_INT || token == WQL_TOK_HEX_INT ||
           token == WQL_TOK_REAL || token == WQL_TOK_NULL;
}

static BOOL IsJoinToken(ULONG token)
{
    return token == WQL_TOK_INNER || token == WQL_TOK_FULL || token == WQL_TOK_LEFT ||
           token == WQL_TOK_RIGHT || token == WQL_TOK_JOIN;
}

static HRESULT ParseRelExpr(WQL_PARSER *parser, WQL_EXPR **result);

/*---------------------------------------------------------------------------
  Numbers. XP's own digit loops, with their exact limits: the whole token
  must be digits (after a leading '-').
---------------------------------------------------------------------------*/

/* "-digits". XP stops taking digits once the value reaches
   0x0FFFFFFFFFFFFFFF, and otherwise goes on while it stays non-negative; a
   value that wrapped past 2^63 is accepted only as -2^63. */
static BOOL ParseSigned64(const WCHAR *text, LONGLONG *result)
{
    LONGLONG value = 0;
    BOOL negative = FALSE;
    if (*text == '-') { negative = TRUE; text++; }
    do {
        if (value >= 0x0FFFFFFFFFFFFFFFLL) break;
        if (*text < '0' || *text > '9') break;
        value = (LONGLONG)((ULONGLONG)value * 10 + (ULONGLONG)(*text - '0'));
        text++;
    } while (value >= 0);
    if (*text != 0) return FALSE;
    if (value < 0) {
        if (!negative || (ULONGLONG)value != 0x8000000000000000ULL) return FALSE;
        *result = value;
    } else {
        *result = negative ? -value : value;
    }
    return TRUE;
}

/* "digits". XP refuses a step that makes the value smaller and stops taking
   digits once the value reaches 0x1FFFFFFFFFFFFFFF. (The step check does not
   catch every wrap -- 23058430092136939500 is accepted as
   4611686018427387884 -- and that is kept: it is what XP's providers saw.) */
static BOOL ParseUnsigned64(const WCHAR *text, ULONGLONG *result)
{
    ULONGLONG value = 0;
    while (*text >= '0' && *text <= '9') {
        ULONGLONG next = value * 10 + (ULONGLONG)(*text - '0');
        if (next < value) return FALSE;
        text++;
        value = next;
        if (next >= 0x1FFFFFFFFFFFFFFFULL) break;
    }
    if (*text != 0) return FALSE;
    *result = value;
    return TRUE;
}

/* An integer literal as XP types it: VT_I4 when it fits, then VT_UI4 (no
   sign), VT_I8, VT_UI8 (no sign). */
static BOOL ParseIntegerConstant(const WCHAR *text, WQL_CONSTANT *constant)
{
    if (text[0] == 0) return FALSE;
    if (text[0] == '-') {
        LONGLONG value;
        if (!ParseSigned64(text, &value)) return FALSE;
        if (value >= -0x80000000LL) { constant->type = WU_VT_I4; constant->value.i4 = (LONG)value; }
        else                        { constant->type = WU_VT_I8; constant->value.i8 = value; }
    } else {
        ULONGLONG value;
        if (!ParseUnsigned64(text, &value)) return FALSE;
        if (value <= 0x7FFFFFFFULL)               { constant->type = WU_VT_I4;  constant->value.i4 = (LONG)value; }
        else if (value <= 0xFFFFFFFFULL)          { constant->type = WU_VT_UI4; constant->value.ui4 = (ULONG)value; }
        else if (value <= 0x7FFFFFFFFFFFFFFFULL)  { constant->type = WU_VT_I8;  constant->value.i8 = (LONGLONG)value; }
        else                                      { constant->type = WU_VT_UI8; constant->value.ui8 = value; }
    }
    return TRUE;
}

/* A real literal, converted by OLE Automation with the en-US locale (so "."
   is the decimal point on every language edition), as XP converts it. */
#define WU_LOCALE_ENGLISH_US       0x0409
#define WU_VARIANT_NOUSEROVERRIDE  0x4

static BOOL ParseRealConstant(const WCHAR *text, WQL_CONSTANT *constant)
{
    WU_VARIANT value;
    BOOL ok = FALSE;
    VariantInit(&value);
    value.vt = WU_VT_BSTR;
    value.value.bstrVal = SysAllocString(text);
    if (value.value.bstrVal == NULL) return FALSE;
    if (WU_SUCCEEDED(VariantChangeTypeEx(&value, &value, WU_LOCALE_ENGLISH_US, WU_VARIANT_NOUSEROVERRIDE, WU_VT_R8)) &&
        value.vt == WU_VT_R8) {
        constant->type = WU_VT_R8;
        constant->value.r8 = value.value.dblVal;
        ok = TRUE;
    }
    VariantClear(&value);
    return ok;
}

/* A literal: string, integer, real or NULL. Hexadecimal tokens fail here
   (XP's integer conversion stops at the 'x'). */
static HRESULT ParseConstant(WQL_PARSER *parser, WQL_CONSTANT **result)
{
    WQL_CONSTANT *constant = ALLOC(WQL_CONSTANT);
    *result = NULL;
    if (constant == NULL) return NO_MEMORY;
    constant->type = WU_VT_NULL;
    switch (parser->token) {
    case WQL_TOK_QSTRING:
        constant->type = WU_VT_LPWSTR;
        constant->value.string = DUP(ParserText(parser));
        if (constant->value.string == NULL) return NO_MEMORY;
        break;
    case WQL_TOK_INT:
    case WQL_TOK_HEX_INT:
        if (!ParseIntegerConstant(ParserText(parser), constant)) return SYNTAX_ERROR;
        break;
    case WQL_TOK_REAL:
        if (!ParseRealConstant(ParserText(parser), constant)) return SYNTAX_ERROR;
        break;
    case WQL_TOK_NULL:
        break;
    default:
        return SYNTAX_ERROR;
    }
    if (!Next(parser)) return SYNTAX_ERROR;
    *result = constant;
    return WU_S_OK;
}

/*---------------------------------------------------------------------------
  Names.
---------------------------------------------------------------------------*/

/* name { . name } -- the first part an identifier (or COUNT), the others
   identifiers or "*". Dotted names and the system property __CLASS are
   noted in the parsed features. */
static HRESULT ParseQualifiedName(WQL_PARSER *parser, WQL_QUALIFIED_NAME **result)
{
    static const WCHAR kClassProperty[] = { '_','_','C','L','A','S','S', 0 };
    WQL_QUALIFIED_NAME *name;
    WQL_NAME_PART *part;
    if (result == NULL) return WBEM_E_INVALID_PARAMETER;
    *result = NULL;
    if (parser->token != WQL_TOK_IDENT && parser->token != WQL_TOK_COUNT) return SYNTAX_ERROR;
    name = ALLOC(WQL_QUALIFIED_NAME);
    part = ALLOC(WQL_NAME_PART);
    if (name == NULL || part == NULL || (part->name = DUP(ParserText(parser))) == NULL ||
        !ListAppend(&parser->arena, &name->parts, part))
        return NO_MEMORY;
    for (;;) {
        if (WuStrCompareNoCase(ParserText(parser), kClassProperty) == 0)
            parser->featureMask |= WMIQ_RPNF_SYSPROP_CLASS_USED;
        if (!Next(parser)) return SYNTAX_ERROR;
        if (parser->token != WQL_TOK_DOT) break;
        if (!Next(parser) || (parser->token != WQL_TOK_IDENT && parser->token != WQL_TOK_ASTERISK))
            return SYNTAX_ERROR;
        parser->featureMask |= WMIQ_RPNF_QUALIFIED_NAMES_USED;
        part = ALLOC(WQL_NAME_PART);
        if (part == NULL || (part->name = DUP(ParserText(parser))) == NULL ||
            !ListAppend(&parser->arena, &name->parts, part))
            return NO_MEMORY;
    }
    *result = name;
    return WU_S_OK;
}

static const WCHAR kAsterisk[] = { '*', 0 };

/* A column reference from a dotted name: "column", "table.column", or a
   complex name of three or more parts. */
static HRESULT MakeColumnRef(WQL_PARSER *parser, WQL_QUALIFIED_NAME *name, WQL_COLUMN_REF **result)
{
    WQL_COLUMN_REF *column;
    *result = NULL;
    if (name == NULL) return WBEM_E_INVALID_PARAMETER;
    column = ALLOC(WQL_COLUMN_REF);
    if (column == NULL) return NO_MEMORY;
    if (name->parts.count == 2 || name->parts.count == 1) {
        WQL_NAME_PART *columnPart = (WQL_NAME_PART *)name->parts.items[name->parts.count - 1];
        column->columnName = DUP(columnPart->name);
        if (column->columnName == NULL) return NO_MEMORY;
        column->flags = WQL_FLAG_COLUMN;
        if (name->parts.count == 2) {
            column->tableName = DUP(((WQL_NAME_PART *)name->parts.items[0])->name);
            if (column->tableName == NULL) return NO_MEMORY;
            column->flags |= WQL_FLAG_TABLE;
        }
        if (WuStrCompareNoCase(kAsterisk, columnPart->name) == 0) column->flags |= WQL_FLAG_ASTERISK;
        if (columnPart->arrayElementUsed) {
            column->flags |= WQL_FLAG_ARRAY_REF;
            column->arrayIndex = columnPart->arrayIndex;
        }
    } else {
        column->flags = WQL_FLAG_COMPLEX_NAME;
    }
    column->qualifiedName = name;
    *result = column;
    return WU_S_OK;
}

/* column [ASC|DESC] { , column [ASC|DESC] } (GROUP BY / ORDER BY). */
static HRESULT ParseColumnRefList(WQL_PARSER *parser)
{
    WQL_QUALIFIED_NAME *name;
    HRESULT hr = ParseQualifiedName(parser, &name);
    if (WU_FAILED(hr)) return hr;
    for (;;) {
        WQL_COLUMN_REF *column = NULL;
        MakeColumnRef(parser, name, &column);              /* XP ignores this result */
        if (parser->token == WQL_TOK_ASC) {
            if (column != NULL) column->flags |= WQL_FLAG_SORT_ASC;
            if (!Next(parser)) return SYNTAX_ERROR;
        } else if (parser->token == WQL_TOK_DESC) {
            if (column != NULL) column->flags |= WQL_FLAG_SORT_DESC;
            if (!Next(parser)) return SYNTAX_ERROR;
        }
        if (parser->token != WQL_TOK_COMMA) return WU_S_OK;
        if (!Next(parser)) return SYNTAX_ERROR;
        hr = ParseQualifiedName(parser, &name);
        if (WU_FAILED(hr)) return hr;
    }
}

/*---------------------------------------------------------------------------
  The SELECT list.
---------------------------------------------------------------------------*/
static HRESULT ParseColumnList(WQL_PARSER *parser, WQL_LIST *columns);

static HRESULT ParseMoreColumns(WQL_PARSER *parser, WQL_LIST *columns)
{
    if (parser->token != WQL_TOK_COMMA) return WU_S_OK;
    if (!Next(parser)) return SYNTAX_ERROR;
    return ParseColumnList(parser, columns);
}

/* COUNT's argument: "(*)" or "(name)". */
static HRESULT ParseCountArgument(WQL_PARSER *parser, WQL_QUALIFIED_NAME **result)
{
    *result = NULL;
    if (parser->token != WQL_TOK_OPEN_PAREN || !Next(parser)) return SYNTAX_ERROR;
    if (parser->token == WQL_TOK_ASTERISK) {
        WQL_QUALIFIED_NAME *name = ALLOC(WQL_QUALIFIED_NAME);
        WQL_NAME_PART *part = ALLOC(WQL_NAME_PART);
        if (name == NULL || part == NULL || (part->name = DUP(kAsterisk)) == NULL ||
            !ListAppend(&parser->arena, &name->parts, part))
            return NO_MEMORY;
        *result = name;
        if (!Next(parser)) return SYNTAX_ERROR;
        parser->featureMask |= WMIQ_RPNF_COUNT_STAR;
    } else if (parser->token == WQL_TOK_IDENT) {
        HRESULT hr = ParseQualifiedName(parser, result);
        if (WU_FAILED(hr)) return hr;
    }
    if (parser->token == WQL_TOK_CLOSE_PAREN && Next(parser)) return WU_S_OK;
    *result = NULL;
    return SYNTAX_ERROR;
}

/* One column of the SELECT list (and, recursively, those after it):
   "*", COUNT(...), a (dotted) name, or UPPER(name) / LOWER(name). XP
   returns after "*" and after COUNT(...) without looking for a comma. */
static HRESULT ParseColumnList(WQL_PARSER *parser, WQL_LIST *columns)
{
    WQL_COLUMN_REF *column;
    WQL_QUALIFIED_NAME *name;
    ULONG functionFlags = 0;
    HRESULT hr;

    if (parser->token == WQL_TOK_ASTERISK) {
        column = ALLOC(WQL_COLUMN_REF);
        if (column == NULL || (column->columnName = DUP(kAsterisk)) == NULL) return NO_MEMORY;
        column->flags = WQL_FLAG_ASTERISK;
        parser->featureMask |= WMIQ_RPNF_FEATURE_SELECT_STAR;
        if (!ListAppend(&parser->arena, columns, column)) return NO_MEMORY;
        return Next(parser) ? WU_S_OK : SYNTAX_ERROR;
    }
    if (parser->token == WQL_TOK_COUNT) {
        static const WCHAR kCount[] = { 'c','o','u','n','t', 0 };
        if (!Next(parser)) return SYNTAX_ERROR;
        if (ParseCountArgument(parser, &name) == WU_S_OK) {
            hr = MakeColumnRef(parser, name, &column);
            if (WU_FAILED(hr)) return hr;
            return ListAppend(&parser->arena, columns, column) ? WU_S_OK : NO_MEMORY;
        }
        /* No argument: "count" is a column name (followed by FROM or a comma). */
        if (parser->token != WQL_TOK_FROM && parser->token != WQL_TOK_COMMA) return SYNTAX_ERROR;
        column = ALLOC(WQL_COLUMN_REF);
        if (column == NULL || (column->columnName = DUP(kCount)) == NULL ||
            !ListAppend(&parser->arena, columns, column))
            return NO_MEMORY;
        if (parser->token == WQL_TOK_FROM) return WU_S_OK;
        return ParseMoreColumns(parser, columns);
    }
    if (parser->token == WQL_TOK_UPPER)      functionFlags = WQL_FLAG_FUNCTIONIZED | WQL_FLAG_UPPER;
    else if (parser->token == WQL_TOK_LOWER) functionFlags = WQL_FLAG_FUNCTIONIZED | WQL_FLAG_LOWER;
    if (functionFlags != 0 && (!Next(parser) || parser->token != WQL_TOK_OPEN_PAREN || !Next(parser)))
        return SYNTAX_ERROR;
    if (parser->token != WQL_TOK_IDENT) return SYNTAX_ERROR;
    hr = ParseQualifiedName(parser, &name);
    if (WU_FAILED(hr)) return hr;
    hr = MakeColumnRef(parser, name, &column);
    if (WU_FAILED(hr)) return hr;
    column->flags |= functionFlags;
    if (functionFlags != 0 && (parser->token != WQL_TOK_CLOSE_PAREN || !Next(parser))) return SYNTAX_ERROR;
    if (!ListAppend(&parser->arena, columns, column)) return NO_MEMORY;
    parser->featureMask |= WMIQ_RPNF_PROJECTION;
    return ParseMoreColumns(parser, columns);
}

/* [ALL | DISTINCT] */
static HRESULT ParseSelectType(WQL_PARSER *parser)
{
    if (parser->token != WQL_TOK_ALL && parser->token != WQL_TOK_DISTINCT) return WU_S_OK;
    return Next(parser) ? WU_S_OK : SYNTAX_ERROR;
}

/*---------------------------------------------------------------------------
  FROM.
---------------------------------------------------------------------------*/

/* Class [AS] -- after AS, XP moves on without taking the alias, so the
   alias name is left as the next token (and a query with one fails). */
static HRESULT ParseTableRef(WQL_PARSER *parser, WCHAR **tableName)
{
    if (parser->token != WQL_TOK_IDENT) return SYNTAX_ERROR;
    *tableName = DUP(ParserText(parser));
    if (*tableName == NULL) return NO_MEMORY;
    if (!Next(parser)) return SYNTAX_ERROR;
    if (parser->token == WQL_TOK_AS && !Next(parser)) return SYNTAX_ERROR;
    return WU_S_OK;
}

/* [namespace] Class | [namespace] { Class, ... } -- the bracketed token is
   current. */
static HRESULT ParseScopedFrom(WQL_PARSER *parser, WQL_FROM *from)
{
    WCHAR *className;
    from->kind = WQL_FROM_SCOPE;
    from->scopePath = DUP(ParserText(parser));
    if (from->scopePath == NULL) return NO_MEMORY;
    if (!Next(parser)) return SYNTAX_ERROR;
    if (parser->token == WQL_TOK_IDENT) {
        if ((className = DUP(ParserText(parser))) == NULL ||
            !ListAppend(&parser->arena, &from->scopeClasses, className))
            return NO_MEMORY;
        if (!Next(parser)) return SYNTAX_ERROR;
    } else if (parser->token == WQL_TOK_OPEN_BRACE) {
        do {
            if (!Next(parser) || parser->token != WQL_TOK_IDENT) return SYNTAX_ERROR;
            if ((className = DUP(ParserText(parser))) == NULL ||
                !ListAppend(&parser->arena, &from->scopeClasses, className))
                return NO_MEMORY;
            if (!Next(parser)) return SYNTAX_ERROR;
        } while (parser->token != WQL_TOK_CLOSE_BRACE);
        if (!Next(parser)) return SYNTAX_ERROR;
    }
    return WU_S_OK;
}

/* ON condition */
static HRESULT ParseOnClause(WQL_PARSER *parser)
{
    WQL_EXPR *condition;
    if (parser->token != WQL_TOK_ON || !Next(parser)) return SYNTAX_ERROR;
    return ParseRelExpr(parser, &condition);
}

/* { [INNER | FULL [OUTER] | LEFT [OUTER] | RIGHT [OUTER]] JOIN Class
     [FIRSTROW] ON condition } -- accepted as XP accepts it; the analysis
   of such a query is WBEM_E_INVALID_QUERY. */
static HRESULT ParseJoins(WQL_PARSER *parser)
{
    static const WCHAR kFirstRow[] = { 'F','I','R','S','T','R','O','W', 0 };
    for (;;) {
        WCHAR *tableName;
        HRESULT hr;
        if (parser->token == WQL_TOK_INNER) {
            if (!Next(parser)) return SYNTAX_ERROR;
        } else if (parser->token == WQL_TOK_FULL || parser->token == WQL_TOK_LEFT ||
                   parser->token == WQL_TOK_RIGHT) {
            if (!Next(parser)) return SYNTAX_ERROR;
            if (parser->token == WQL_TOK_OUTER && !Next(parser)) return SYNTAX_ERROR;
        }
        if (parser->token != WQL_TOK_JOIN || !Next(parser)) return SYNTAX_ERROR;
        hr = ParseTableRef(parser, &tableName);
        if (WU_FAILED(hr)) return hr;
        if (parser->token == WQL_TOK_IDENT) {
            if (WuStrCompareNoCase(kFirstRow, ParserText(parser)) != 0 || !Next(parser)) return SYNTAX_ERROR;
        }
        hr = ParseOnClause(parser);
        if (WU_FAILED(hr)) return hr;
        if (!IsJoinToken(parser->token)) return WU_S_OK;
    }
}

/* FROM table-reference */
static HRESULT ParseFrom(WQL_PARSER *parser, WQL_FROM **result)
{
    WQL_FROM *from;
    WCHAR *tableName;
    HRESULT hr;
    *result = NULL;
    if (parser->token != WQL_TOK_FROM || !Next(parser)) return SYNTAX_ERROR;
    from = ALLOC(WQL_FROM);
    if (from == NULL) return NO_MEMORY;
    *result = from;
    if (parser->token == WQL_TOK_BRACKETED) return ParseScopedFrom(parser, from);
    hr = ParseTableRef(parser, &tableName);
    if (WU_FAILED(hr)) return hr;
    if (!ListAppend(&parser->arena, &from->tables, tableName)) return NO_MEMORY;
    if (parser->token == WQL_TOK_COMMA) {                    /* FROM A, B, ... */
        from->kind = WQL_FROM_TABLE_LIST;
        for (;;) {
            if (!Next(parser)) return SYNTAX_ERROR;
            hr = ParseTableRef(parser, &tableName);
            if (WU_FAILED(hr)) return hr;
            if (!ListAppend(&parser->arena, &from->tables, tableName)) return NO_MEMORY;
            if (parser->token != WQL_TOK_COMMA) return WU_S_OK;
        }
    }
    if (IsJoinToken(parser->token)) {
        from->kind = WQL_FROM_JOIN;
        return ParseJoins(parser);
    }
    from->kind = WQL_FROM_TABLE;
    return WU_S_OK;
}

/*---------------------------------------------------------------------------
  WHERE conditions.
---------------------------------------------------------------------------*/
static HRESULT ParseSubselect(WQL_PARSER *parser);

/* DATEPART(part, column) -- the part one of the table above. */
static HRESULT ParseDatepart(WQL_PARSER *parser)
{
    WQL_QUALIFIED_NAME *name;
    WQL_COLUMN_REF *column;
    HRESULT hr;
    if (parser->token != WQL_TOK_OPEN_PAREN || !Next(parser) || parser->token != WQL_TOK_IDENT) return SYNTAX_ERROR;
    if (SearchKeywordTable(kDateParts, sizeof(kDateParts) / sizeof(kDateParts[0]), ParserText(parser)) == 0)
        return SYNTAX_ERROR;
    if (!Next(parser) || parser->token != WQL_TOK_COMMA || !Next(parser)) return SYNTAX_ERROR;
    hr = ParseQualifiedName(parser, &name);
    if (WU_FAILED(hr)) return hr;
    if (WU_FAILED(MakeColumnRef(parser, name, &column))) return WBEM_E_INVALID_PARAMETER;
    if (parser->token == WQL_TOK_CLOSE_PAREN && Next(parser)) return WU_S_OK;
    return SYNTAX_ERROR;
}

/* ( name-or-constant { , name-or-constant } ) */
static HRESULT ParseArgumentList(WQL_PARSER *parser)
{
    if (parser->token != WQL_TOK_OPEN_PAREN || !Next(parser)) return SYNTAX_ERROR;
    for (;;) {
        HRESULT hr;
        if (parser->token == WQL_TOK_IDENT) {
            WQL_QUALIFIED_NAME *name;
            hr = ParseQualifiedName(parser, &name);
        } else {
            WQL_CONSTANT *constant;
            hr = ParseConstant(parser, &constant);
        }
        if (WU_FAILED(hr)) return hr;
        if (parser->token != WQL_TOK_COMMA) break;
        if (!Next(parser)) return SYNTAX_ERROR;
    }
    if (parser->token != WQL_TOK_CLOSE_PAREN) return SYNTAX_ERROR;
    return Next(parser) ? WU_S_OK : SYNTAX_ERROR;
}

/* DATEPART(...), __QUALIFIER(...) or ISNULL(...) as one side of a
   comparison. XP prints "EMIT: ..." to standard output for the last two (a
   left-over trace, not reproduced); their arguments are read and dropped.
   (__QUALIFIER is never reached: XP's keyword search cannot find it.) */
static HRESULT ParseFunctionSide(WQL_PARSER *parser, WQL_TYPED_EXPR *expr, BOOL leftSide)
{
    static const WCHAR kDatepart[] = { 'D','A','T','E','P','A','R','T', 0 };
    if (parser->token == WQL_TOK_DATEPART) {
        HRESULT hr;
        WCHAR *functionName;
        if (!Next(parser)) return SYNTAX_ERROR;
        hr = ParseDatepart(parser);
        if (WU_FAILED(hr)) return hr;
        functionName = DUP(kDatepart);
        if (functionName == NULL) return NO_MEMORY;
        if (leftSide) { expr->leftFlags |= WQL_FLAG_FUNCTIONIZED;  expr->leftFunction = functionName; }
        else          { expr->rightFlags |= WQL_FLAG_FUNCTIONIZED; expr->rightFunction = functionName; }
        return WU_S_OK;
    }
    if (parser->token == WQL_TOK_QUALIFIER || parser->token == WQL_TOK_ISNULL) {
        if (!Next(parser)) return SYNTAX_ERROR;
        return ParseArgumentList(parser);
    }
    return SYNTAX_ERROR;
}

/* UPPER( or LOWER( before a side: the function's name, or NULL. */
static HRESULT ParseSideFunction(WQL_PARSER *parser, ULONG *flags, WCHAR **functionName, BOOL *inParentheses)
{
    static const WCHAR kUpper[] = { 'U','P','P','E','R', 0 };
    static const WCHAR kLower[] = { 'L','O','W','E','R', 0 };
    if (parser->token == WQL_TOK_UPPER) {
        *flags |= WQL_FLAG_FUNCTIONIZED;
        if ((*functionName = DUP(kUpper)) == NULL) return NO_MEMORY;
        if (!Next(parser) || parser->token != WQL_TOK_OPEN_PAREN || !Next(parser)) return SYNTAX_ERROR;
        *inParentheses = TRUE;
    }
    if (parser->token == WQL_TOK_LOWER) {                    /* XP checks LOWER after UPPER too */
        *flags |= WQL_FLAG_FUNCTIONIZED;
        if ((*functionName = DUP(kLower)) == NULL) return NO_MEMORY;
        if (!Next(parser) || parser->token != WQL_TOK_OPEN_PAREN || !Next(parser)) return SYNTAX_ERROR;
        *inParentheses = TRUE;
    }
    return WU_S_OK;
}

/* Store a parsed name as one side: column, table.column, or a complex name. */
static HRESULT StoreSideName(WQL_PARSER *parser, WQL_QUALIFIED_NAME *name, WCHAR **table, WCHAR **column,
                             ULONG *flags, ULONG *arrayIndex, WQL_QUALIFIED_NAME **complexName)
{
    WQL_NAME_PART *columnPart;
    if (name->parts.count != 1 && name->parts.count != 2) {
        *complexName = name;
        return WU_S_OK;
    }
    columnPart = (WQL_NAME_PART *)name->parts.items[name->parts.count - 1];
    *column = DUP(columnPart->name);
    if (*column == NULL) return NO_MEMORY;
    *flags |= WQL_FLAG_COLUMN;
    if (name->parts.count == 2) {
        *table = DUP(((WQL_NAME_PART *)name->parts.items[0])->name);
        if (*table == NULL) return NO_MEMORY;
        *flags |= WQL_FLAG_TABLE;
    }
    if (columnPart->arrayElementUsed) {
        *flags |= WQL_FLAG_ARRAY_REF;
        *arrayIndex = columnPart->arrayIndex;
    }
    return WU_S_OK;
}

static HRESULT CloseSideParenthesis(WQL_PARSER *parser, BOOL inParentheses)
{
    if (inParentheses && (parser->token != WQL_TOK_CLOSE_PAREN || !Next(parser))) return SYNTAX_ERROR;
    return WU_S_OK;
}

/* The left side of a comparison: [UPPER(|LOWER(] (name | constant) [)], or
   a function. */
static HRESULT ParseLeftSide(WQL_PARSER *parser, WQL_TYPED_EXPR *expr)
{
    WCHAR *functionName = NULL;
    BOOL inParentheses = FALSE;
    HRESULT hr = ParseSideFunction(parser, &expr->leftFlags, &functionName, &inParentheses);
    if (WU_FAILED(hr)) return hr;
    if (parser->token == WQL_TOK_DATEPART || parser->token == WQL_TOK_QUALIFIER || parser->token == WQL_TOK_ISNULL)
        return ParseFunctionSide(parser, expr, TRUE);
    if (IsConstantToken(parser->token)) {
        hr = ParseConstant(parser, &expr->constant);
        if (WU_FAILED(hr)) return hr;
        expr->leftFlags |= WQL_FLAG_CONST;
        expr->constantFunction = functionName;
    } else {
        WQL_QUALIFIED_NAME *name;
        hr = ParseQualifiedName(parser, &name);
        if (WU_FAILED(hr)) return hr;
        expr->leftFunction = functionName;
        hr = StoreSideName(parser, name, &expr->leftTable, &expr->leftColumn, &expr->leftFlags,
                           &expr->leftArrayIndex, &expr->leftComplexName);
        if (WU_FAILED(hr)) return hr;
    }
    return CloseSideParenthesis(parser, inParentheses);
}

/* (SELECT ...) | (constant, ...) | (name) -- XP refuses a name in
   parentheses with WBEM_E_INVALID_PARAMETER. */
static HRESULT ParseParenthesisedRight(WQL_PARSER *parser, WQL_TYPED_EXPR *expr)
{
    HRESULT hr;
    if (parser->token != WQL_TOK_OPEN_PAREN || !Next(parser)) return SYNTAX_ERROR;
    if (parser->token == WQL_TOK_SELECT) {
        hr = ParseSubselect(parser);
        if (WU_FAILED(hr)) return hr;
        if (expr->relOperator == WQL_TOK_IN)          expr->relOperator = WQL_TOK_IN_SUBSELECT;
        else if (expr->relOperator == WQL_TOK_NOT_IN) expr->relOperator = WQL_TOK_NOT_IN_SUBSELECT;
    } else if (parser->token == WQL_TOK_IDENT) {
        return ParseQualifiedName(parser, NULL);
    } else {
        WQL_LIST *list = ALLOC(WQL_LIST);
        if (list == NULL) return NO_MEMORY;
        for (;;) {
            if (IsConstantToken(parser->token)) {
                WQL_CONSTANT *constant;
                hr = ParseConstant(parser, &constant);
                if (WU_FAILED(hr)) return hr;
                if (!ListAppend(&parser->arena, list, constant)) return NO_MEMORY;
            }
            if (parser->token != WQL_TOK_COMMA) break;
            if (!Next(parser)) return SYNTAX_ERROR;
        }
        expr->constantList = list;
    }
    if (parser->token != WQL_TOK_CLOSE_PAREN) return SYNTAX_ERROR;
    return Next(parser) ? WU_S_OK : SYNTAX_ERROR;
}

/* The right side: [UPPER(|LOWER(] (constant [AND constant] | name) [)], a
   parenthesised list or subselect, or a function. Constants on both sides
   are refused. */
static HRESULT ParseRightSide(WQL_PARSER *parser, WQL_TYPED_EXPR *expr)
{
    WCHAR *functionName = NULL;
    BOOL inParentheses = FALSE;
    HRESULT hr = ParseSideFunction(parser, &expr->rightFlags, &functionName, &inParentheses);
    if (WU_FAILED(hr)) return hr;
    if (parser->token == WQL_TOK_DATEPART || parser->token == WQL_TOK_QUALIFIER || parser->token == WQL_TOK_ISNULL)
        return ParseFunctionSide(parser, expr, FALSE);
    if (IsConstantToken(parser->token)) {
        if (expr->constant != NULL) return SYNTAX_ERROR;
        hr = ParseConstant(parser, &expr->constant);
        if (WU_FAILED(hr)) return hr;
        expr->rightFlags |= WQL_FLAG_CONST;
        expr->constantFunction = functionName;
        if (expr->relOperator == WQL_TOK_BETWEEN || expr->relOperator == WQL_TOK_NOT_BETWEEN) {
            if (parser->token != WQL_TOK_AND || !Next(parser)) return SYNTAX_ERROR;
            hr = ParseConstant(parser, &expr->constant2);
            if (WU_FAILED(hr)) return hr;
            expr->rightFlags |= WQL_FLAG_CONST_RANGE;
        }
    } else if (parser->token == WQL_TOK_OPEN_PAREN) {
        hr = ParseParenthesisedRight(parser, expr);
        if (WU_FAILED(hr)) return hr;
    } else {
        WQL_QUALIFIED_NAME *name;
        hr = ParseQualifiedName(parser, &name);
        if (WU_FAILED(hr)) return hr;
        expr->rightFunction = functionName;
        hr = StoreSideName(parser, name, &expr->rightTable, &expr->rightColumn, &expr->rightFlags,
                           &expr->rightArrayIndex, &expr->rightComplexName);
        if (WU_FAILED(hr)) return hr;
    }
    return CloseSideParenthesis(parser, inParentheses);
}

/* NOT followed by LIKE, BETWEEN, NULL or IN. */
static HRESULT ParseNegatedOperator(WQL_PARSER *parser, ULONG *relOperator)
{
    switch (parser->token) {
    case WQL_TOK_LIKE:    *relOperator = WQL_TOK_NOT_LIKE;    break;
    case WQL_TOK_BETWEEN: *relOperator = WQL_TOK_NOT_BETWEEN; break;
    case WQL_TOK_NULL:    *relOperator = WQL_TOK_NOT_NULL;    break;
    case WQL_TOK_IN:      *relOperator = WQL_TOK_NOT_IN;      break;
    default:              return SYNTAX_ERROR;
    }
    return Next(parser) ? WU_S_OK : SYNTAX_ERROR;
}

/* The comparison operator: = <> != < <= > >= LIKE, NOT LIKE/BETWEEN/NULL/IN,
   IS [NOT] NULL (and XP's IS LIKE / IS BETWEEN / IS IN, which mean the same
   as without IS), BETWEEN, ISA, IN. */
static HRESULT ParseRelOperator(WQL_PARSER *parser, ULONG *relOperator)
{
    *relOperator = 1;
    switch (parser->token) {
    case WQL_TOK_NOT:
        if (!Next(parser)) return SYNTAX_ERROR;
        return ParseNegatedOperator(parser, relOperator);
    case WQL_TOK_LE: case WQL_TOK_LT: case WQL_TOK_GE: case WQL_TOK_GT:
    case WQL_TOK_EQ: case WQL_TOK_NE: case WQL_TOK_LIKE: case WQL_TOK_BETWEEN: case WQL_TOK_IN:
        *relOperator = parser->token;
        break;
    case WQL_TOK_IS:
        if (!Next(parser)) return SYNTAX_ERROR;
        switch (parser->token) {
        case WQL_TOK_BETWEEN: case WQL_TOK_LIKE: case WQL_TOK_IN:
            *relOperator = parser->token;
            break;
        case WQL_TOK_NOT:
            if (!Next(parser)) return SYNTAX_ERROR;
            return ParseNegatedOperator(parser, relOperator);
        case WQL_TOK_NULL:
            *relOperator = WQL_TOK_ISNULL;
            break;
        default:
            return SYNTAX_ERROR;
        }
        break;
    case WQL_TOK_ISA:
        *relOperator = WQL_TOK_ISA;
        if (!Next(parser)) return SYNTAX_ERROR;
        parser->featureMask |= WMIQ_RPNF_ISA_USED;
        return WU_S_OK;
    default:
        return SYNTAX_ERROR;
    }
    return Next(parser) ? WU_S_OK : SYNTAX_ERROR;
}

/* <, <=, >, >= seen from the other side. */
static ULONG MirrorOperator(ULONG relOperator)
{
    switch (relOperator) {
    case WQL_TOK_LE: return WQL_TOK_GE;
    case WQL_TOK_LT: return WQL_TOK_GT;
    case WQL_TOK_GE: return WQL_TOK_LE;
    case WQL_TOK_GT: return WQL_TOK_LT;
    default:         return relOperator;
    }
}

/* left operator [right]. A constant on the left is moved to the right
   ("1 = B" becomes "B = 1", "1 < B" becomes "B > 1"). */
static HRESULT ParseTypedExpr(WQL_PARSER *parser, WQL_EXPR **result)
{
    WQL_EXPR *node = ALLOC(WQL_EXPR);
    WQL_TYPED_EXPR *expr = ALLOC(WQL_TYPED_EXPR);
    ULONG relOperator;
    HRESULT hr;
    *result = node;
    if (node == NULL || expr == NULL) return NO_MEMORY;
    node->kind = WQL_TOK_TYPED_EXPR;
    hr = ParseLeftSide(parser, expr);
    if (WU_FAILED(hr)) return hr;
    hr = ParseRelOperator(parser, &relOperator);
    if (WU_FAILED(hr)) return hr;
    expr->relOperator = relOperator;
    if (relOperator != WQL_TOK_ISNULL && relOperator != WQL_TOK_NOT_NULL) {
        hr = ParseRightSide(parser, expr);
        if (WU_FAILED(hr)) return hr;
        if (expr->constantList != NULL) {
            if (expr->relOperator == WQL_TOK_IN)     expr->relOperator = WQL_TOK_IN_CONST_LIST;
            if (expr->relOperator == WQL_TOK_NOT_IN) expr->relOperator = WQL_TOK_NOT_IN_CONST_LIST;
        }
        if (expr->constant != NULL && (expr->rightColumn != NULL || expr->rightComplexName != NULL)) {
            ULONG swappedFlags = expr->leftFlags;
            expr->relOperator = MirrorOperator(expr->relOperator);
            if (expr->rightColumn != NULL) {
                expr->leftColumn = expr->rightColumn;
                expr->leftTable = expr->rightTable;
                expr->rightTable = NULL;
                expr->rightColumn = NULL;
            } else {
                expr->leftComplexName = expr->rightComplexName;
                expr->rightComplexName = NULL;
            }
            expr->leftFlags = expr->rightFlags;
            expr->rightFlags = swappedFlags;
            expr->leftFunction = expr->rightFunction;
            expr->rightFunction = NULL;
        }
    }
    node->typed = expr;
    return WU_S_OK;
}

/* NOT condition | ( condition ) | comparison. NOT takes the whole condition
   after it (OR included), as on XP; any failure inside parentheses is a
   syntax error. */
static HRESULT ParseRelSimple(WQL_PARSER *parser, WQL_EXPR **result)
{
    *result = NULL;
    if (parser->token == WQL_TOK_NOT) {
        WQL_EXPR *node, *operand;
        HRESULT hr;
        if (!Next(parser)) return SYNTAX_ERROR;
        node = ALLOC(WQL_EXPR);
        if (node == NULL) return NO_MEMORY;
        node->kind = WQL_TOK_NOT;
        hr = ParseRelExpr(parser, &operand);
        if (WU_FAILED(hr)) return hr;
        node->left = operand;
        *result = node;
        return WU_S_OK;
    }
    if (parser->token == WQL_TOK_OPEN_PAREN) {
        WQL_EXPR *inner;
        if (!Next(parser)) return SYNTAX_ERROR;
        if (ParseRelExpr(parser, &inner) == WU_S_OK && parser->token == WQL_TOK_CLOSE_PAREN && Next(parser)) {
            *result = inner;
            return WU_S_OK;
        }
        return SYNTAX_ERROR;
    }
    return ParseTypedExpr(parser, result);
}

/* operand { op operand } for one of AND / OR, left-associative. */
static HRESULT ParseBinaryChain(WQL_PARSER *parser, ULONG operatorToken, WQL_EXPR *first, WQL_EXPR **result,
                                HRESULT (*parseOperand)(WQL_PARSER *, WQL_EXPR **))
{
    *result = first;
    while (parser->token == operatorToken) {
        WQL_EXPR *node, *operand;
        HRESULT hr;
        if (!Next(parser)) return SYNTAX_ERROR;
        node = ALLOC(WQL_EXPR);
        if (node == NULL) return NO_MEMORY;
        node->kind = operatorToken;
        node->left = *result;
        *result = node;
        hr = parseOperand(parser, &operand);
        if (WU_FAILED(hr)) return hr;
        node->right = operand;
    }
    return WU_S_OK;
}

static HRESULT ParseRelTerm(WQL_PARSER *parser, WQL_EXPR **result)
{
    WQL_EXPR *first;
    HRESULT hr = ParseRelSimple(parser, &first);
    if (WU_FAILED(hr)) return hr;
    return ParseBinaryChain(parser, WQL_TOK_AND, first, result, ParseRelSimple);
}

static HRESULT ParseRelExpr(WQL_PARSER *parser, WQL_EXPR **result)
{
    WQL_EXPR *first;
    HRESULT hr;
    *result = NULL;
    hr = ParseRelTerm(parser, &first);
    if (WU_FAILED(hr)) return hr;
    return ParseBinaryChain(parser, WQL_TOK_OR, first, result, ParseRelTerm);
}

/* [GROUP BY columns [HAVING condition]] [ORDER BY columns [ASC|DESC], ...].
   XP ignores the result of the HAVING condition. */
static HRESULT ParseWhereOptions(WQL_PARSER *parser)
{
    HRESULT hr;
    if (parser->token == WQL_TOK_GROUP) {
        if (!Next(parser) || parser->token != WQL_TOK_BY || !Next(parser)) return SYNTAX_ERROR;
        hr = ParseColumnRefList(parser);
        if (WU_FAILED(hr)) return hr;
        if (parser->token == WQL_TOK_HAVING && Next(parser)) {
            WQL_EXPR *having;
            ParseRelExpr(parser, &having);
        }
        parser->featureMask |= WMIQ_RPNF_GROUP_BY_HAVING;
    }
    if (parser->token == WQL_TOK_ORDER) {
        if (!Next(parser) || parser->token != WQL_TOK_BY || !Next(parser)) return SYNTAX_ERROR;
        parser->featureMask |= WMIQ_RPNF_ORDER_BY;
        hr = ParseColumnRefList(parser);
        if (WU_FAILED(hr)) return hr;
    }
    return WU_S_OK;
}

/* [WHERE condition] options */
static HRESULT ParseWhere(WQL_PARSER *parser, WQL_EXPR **condition)
{
    HRESULT hr;
    *condition = NULL;
    if (parser->token == WQL_TOK_WHERE) {
        if (!Next(parser)) return SYNTAX_ERROR;
        parser->featureMask |= WMIQ_RPNF_WHERE_CLAUSE_PRESENT;
        hr = ParseRelExpr(parser, condition);
        if (WU_FAILED(hr)) return hr;
    }
    return ParseWhereOptions(parser);
}

/* SELECT ... inside IN ( ... ). */
static HRESULT ParseSubselect(WQL_PARSER *parser)
{
    WQL_LIST *columns = ALLOC(WQL_LIST);
    WQL_FROM *from;
    WQL_EXPR *condition;
    HRESULT hr;
    if (columns == NULL) return NO_MEMORY;
    if (parser->token != WQL_TOK_SELECT || !Next(parser)) return SYNTAX_ERROR;
    hr = ParseSelectType(parser);
    if (WU_SUCCEEDED(hr)) hr = ParseColumnList(parser, columns);
    if (WU_SUCCEEDED(hr)) hr = ParseFrom(parser, &from);
    if (WU_SUCCEEDED(hr)) hr = ParseWhere(parser, &condition);
    return hr;
}

/* SELECT [ALL|DISTINCT] columns FROM ... [WHERE ...] [GROUP BY ...]
   [ORDER BY ...], to the end of the text. */
static HRESULT ParseSelect(WQL_PARSER *parser)
{
    WQL_ROOT *root = parser->root;
    HRESULT hr = ParseSelectType(parser);
    if (WU_FAILED(hr)) return hr;
    root->selectColumns = ALLOC(WQL_LIST);
    if (root->selectColumns == NULL) return NO_MEMORY;
    hr = ParseColumnList(parser, root->selectColumns);
    if (WU_FAILED(hr)) return hr;
    hr = ParseFrom(parser, &root->selectFrom);
    if (WU_FAILED(hr)) return hr;
    hr = ParseWhere(parser, &root->selectWhere);
    if (WU_FAILED(hr)) return hr;
    return parser->token == WQL_TOK_EOF ? WU_S_OK : SYNTAX_ERROR;
}

/* DELETE FROM Class [WHERE ...] */
static HRESULT ParseDelete(WQL_PARSER *parser)
{
    WCHAR *tableName;
    WQL_EXPR *condition;
    HRESULT hr;
    if (parser->token != WQL_TOK_FROM || !Next(parser)) return SYNTAX_ERROR;
    hr = ParseTableRef(parser, &tableName);
    if (WU_FAILED(hr)) return hr;
    hr = ParseWhere(parser, &condition);
    if (WU_FAILED(hr)) return hr;
    return parser->token == WQL_TOK_EOF ? WU_S_OK : SYNTAX_ERROR;
}

/*===========================================================================
  ASSOCIATORS OF / REFERENCES OF. XP reads these with a lexer of their own
  over the whole text:
      (ASSOCIATORS | REFERENCES) OF {object path}
      [WHERE keyword...]
  keywords: RESULTCLASS = name, ROLE = name, REQUIREDQUALIFIER = name,
  ASSOCCLASS / RESULTROLE / REQUIREDASSOCQUALIFIER = name (ASSOCIATORS
  only), CLASSDEFSONLY, KEYSONLY, SCHEMAONLY, CLASSREFSONLY (not both
  SCHEMAONLY and CLASSDEFSONLY). The object path is parsed with
  CLSID_WbemDefPath (created through COM, as on XP).
===========================================================================*/
/* The part of IWbemPath the association query uses (wmiutils.idl order). */
typedef struct _WU_PATH_PARSER WU_PATH_PARSER;
typedef struct _WU_PATH_PARSER_VTBL {
    HRESULT (WINAPI *QueryInterface)(WU_PATH_PARSER *self, WU_REFGUID iid, void **object);
    ULONG   (WINAPI *AddRef)(WU_PATH_PARSER *self);
    ULONG   (WINAPI *Release)(WU_PATH_PARSER *self);
    HRESULT (WINAPI *SetText)(WU_PATH_PARSER *self, ULONG mode, LPCWSTR text);
} WU_PATH_PARSER_VTBL;
struct _WU_PATH_PARSER { const WU_PATH_PARSER_VTBL *lpVtbl; };

#define WU_CLSCTX_INPROC_SERVER        0x1
#define WU_WBEMPATH_CREATE_ACCEPT_ALL  0x4

enum { ASSOC_TOK_EOF = 0, ASSOC_TOK_ERROR = 1, ASSOC_TOK_PATH = 0x65, ASSOC_TOK_IDENT = 0x66,
       ASSOC_TOK_DOT = 0x67, ASSOC_TOK_EQUALS = 0x68, ASSOC_TOK_COLON = 0x69 };

/* Identifiers [A-Za-z_][A-Za-z0-9_]*; {...} the path, kept verbatim
   (quoted strings inside it may contain '}' and backslash escapes). */
static ULONG AssocLexNext(WQL_LEXER *lexer)
{
    WCHAR c;
    lexer->length = 0;
    if (lexer->text != NULL) lexer->text[0] = 0;
    lexer->passedEnd = FALSE;
    for (;;) {
        LEX_READ(c);
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') continue;
        break;
    }
    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_') {
        LexerAccept(lexer, c);
        for (;;) {
            LEX_READ(c);
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' || IsWqlDigit(c))) {
                LexerUnread(lexer);
                return ASSOC_TOK_IDENT;
            }
            LexerAccept(lexer, c);
        }
    }
    switch (c) {
    case 0:   return ASSOC_TOK_EOF;
    case '=': LexerAccept(lexer, c); return ASSOC_TOK_EQUALS;
    case '.': LexerAccept(lexer, c); return ASSOC_TOK_DOT;
    case ':': LexerAccept(lexer, c); return ASSOC_TOK_COLON;
    case '{':
        for (;;) {
            LEX_READ(c);
            if (c == '}') return ASSOC_TOK_PATH;
            LexerAccept(lexer, c);
            if (c == '"') {                               /* a quoted string inside the path */
                for (;;) {
                    LEX_READ(c);
                    LexerAccept(lexer, c);
                    if (c == 0) return ASSOC_TOK_ERROR;
                    if (c == '"') break;
                    if (c == '\\') { LEX_READ(c); LexerAccept(lexer, c); }
                }
            }
        }
    default:
        LexerAccept(lexer, c);
        return ASSOC_TOK_ERROR;
    }
}

static BOOL AssocKeywordIs(const WQL_LEXER *lexer, const char *keyword)
{
    return lexer->text != NULL && CompareWithKeyword(lexer->text, keyword) == 0;
}

/* keyword = name: the name into *field (each keyword once). */
static BOOL AssocReadAssignment(WQL_PARSER *parser, WCHAR **field)
{
    if (*field != NULL || AssocLexNext(&parser->lexer) != ASSOC_TOK_EQUALS ||
        AssocLexNext(&parser->lexer) != ASSOC_TOK_IDENT)
        return FALSE;
    *field = DUP(parser->lexer.text);
    return *field != NULL;
}

static HRESULT ParseAssocQuery(WQL_PARSER *parser)
{
    SWbemAssocQueryInf *info = ALLOC(SWbemAssocQueryInf);
    WQL_LEXER *lexer = &parser->lexer;
    WU_PATH_PARSER *pathParser = NULL;
    ULONG token;
    BOOL sawKeyword = FALSE, ok = FALSE;
    HRESULT hr;

    if (info == NULL) return NO_MEMORY;
    info->m_uVersion = 2;                                     /* XP's values */
    info->m_uAnalysisType = 2;
    info->m_pszQueryText = DUP(parser->queryText);
    if (info->m_pszQueryText == NULL) return NO_MEMORY;

    lexer->cursor = parser->queryText;
    if (AssocLexNext(lexer) == ASSOC_TOK_IDENT) {
        if (AssocKeywordIs(lexer, "References"))       info->m_uFeatureMask |= WMIQ_ASSOCQ_REFERENCES;
        else if (AssocKeywordIs(lexer, "Associators")) info->m_uFeatureMask |= WMIQ_ASSOCQ_ASSOCIATORS;
        if (info->m_uFeatureMask != 0 && AssocLexNext(lexer) == ASSOC_TOK_IDENT && AssocKeywordIs(lexer, "of") &&
            AssocLexNext(lexer) == ASSOC_TOK_PATH && (info->m_pszPath = DUP(lexer->text)) != NULL) {
            token = AssocLexNext(lexer);
            if (token == ASSOC_TOK_EOF) {
                ok = TRUE;
            } else if (token == ASSOC_TOK_IDENT && AssocKeywordIs(lexer, "where")) {
                BOOL references = (info->m_uFeatureMask & WMIQ_ASSOCQ_REFERENCES) != 0;
                for (;;) {
                    token = AssocLexNext(lexer);
                    if (token == ASSOC_TOK_EOF) { ok = sawKeyword; break; }
                    if (token != ASSOC_TOK_IDENT) break;
                    sawKeyword = TRUE;
                    if (AssocKeywordIs(lexer, "RESULTCLASS")) {
                        if (!AssocReadAssignment(parser, &info->m_pszResultClass)) break;
                        info->m_uFeatureMask |= WMIQ_ASSOCQ_RESULTCLASS;
                    } else if (AssocKeywordIs(lexer, "ROLE")) {
                        if (!AssocReadAssignment(parser, &info->m_pszRole)) break;
                        info->m_uFeatureMask |= WMIQ_ASSOCQ_ROLE;
                    } else if (AssocKeywordIs(lexer, "RESULTROLE")) {
                        if (references || !AssocReadAssignment(parser, &info->m_pszResultRole)) break;
                        info->m_uFeatureMask |= WMIQ_ASSOCQ_RESULTROLE;
                    } else if (AssocKeywordIs(lexer, "ASSOCCLASS")) {
                        if (references || !AssocReadAssignment(parser, &info->m_pszAssocClass)) break;
                        info->m_uFeatureMask |= WMIQ_ASSOCQ_ASSOCCLASS;
                    } else if (AssocKeywordIs(lexer, "REQUIREDQUALIFIER")) {
                        if (!AssocReadAssignment(parser, &info->m_pszRequiredQualifier)) break;
                        info->m_uFeatureMask |= WMIQ_ASSOCQ_REQUIREDQUALIFIER;
                    } else if (AssocKeywordIs(lexer, "REQUIREDASSOCQUALIFIER")) {
                        if (references || !AssocReadAssignment(parser, &info->m_pszRequiredAssocQualifier)) break;
                        info->m_uFeatureMask |= WMIQ_ASSOCQ_REQUIREDASSOCQUALIFIER;
                    } else if (AssocKeywordIs(lexer, "CLASSDEFSONLY")) {
                        info->m_uFeatureMask |= WMIQ_ASSOCQ_CLASSDEFSONLY;
                    } else if (AssocKeywordIs(lexer, "KEYSONLY")) {
                        info->m_uFeatureMask |= WMIQ_ASSOCQ_KEYSONLY;
                    } else if (AssocKeywordIs(lexer, "SCHEMAONLY")) {
                        info->m_uFeatureMask |= WMIQ_ASSOCQ_SCHEMAONLY;
                    } else if (AssocKeywordIs(lexer, "CLASSREFSONLY")) {
                        info->m_uFeatureMask |= WMIQ_ASSOCQ_CLASSREFSONLY;
                    } else {
                        break;
                    }
                }
            }
            if (ok && (info->m_uFeatureMask & WMIQ_ASSOCQ_SCHEMAONLY) &&
                (info->m_uFeatureMask & WMIQ_ASSOCQ_CLASSDEFSONLY))
                ok = FALSE;
        }
    }
    if (lexer->outOfMemory) return NO_MEMORY;
    if (!ok) return WBEM_E_INVALID_QUERY;

    /* The object path, through the registered path parser (CoCreateInstance,
       as on XP). The analysis belongs to the parse from here on, so its path
       object is released with the parse whatever happens next (GetAnalysis
       hands it out only after a successful parse). */
    parser->root->assocInfo = info;
    hr = CoCreateInstance(&WU_CLSID_WbemDefPath, NULL, WU_CLSCTX_INPROC_SERVER, &WU_IID_IWbemPath,
                          (void **)&pathParser);
    if (WU_FAILED(hr)) return WBEM_E_FAILED;
    info->m_pPath = (WU_UNKNOWN *)pathParser;
    if (WU_FAILED(pathParser->lpVtbl->SetText(pathParser, WU_WBEMPATH_CREATE_ACCEPT_ALL, info->m_pszPath)))
        return WBEM_E_FAILED;
    return WU_S_OK;
}

/*===========================================================================
  Parser life cycle.
===========================================================================*/
static void ParserDestroy(WQL_PARSER *parser)
{
    if (parser == NULL) return;
    if (parser->root != NULL && parser->root->assocInfo != NULL && parser->root->assocInfo->m_pPath != NULL)
        parser->root->assocInfo->m_pPath->lpVtbl->Release(parser->root->assocInfo->m_pPath);
    ArenaFreeAll(&parser->arena);
    WuFree(parser->lexer.text);
    WuFree(parser->queryText);
    WuFree(parser);
}

static WQL_PARSER *ParserCreate(LPCWSTR query)
{
    WQL_PARSER *parser = (WQL_PARSER *)WuAllocZero(sizeof(*parser));
    if (parser == NULL) return NULL;
    parser->queryText = WuStrDup(query);
    if (parser->queryText == NULL) { WuFree(parser); return NULL; }
    return parser;
}

/* The statement: SELECT, DELETE, ASSOCIATORS OF / REFERENCES OF. INSERT and
   UPDATE are recognised and refused, as on XP. */
static HRESULT ParserParse(WQL_PARSER *parser)
{
    HRESULT hr;
    parser->root = ALLOC(WQL_ROOT);
    if (parser->root == NULL) return NO_MEMORY;
    parser->lexer.cursor = parser->queryText;
    if (!Next(parser)) return SYNTAX_ERROR;
    switch (parser->token) {
    case WQL_TOK_SELECT:
        if (!Next(parser)) return SYNTAX_ERROR;
        hr = ParseSelect(parser);
        if (WU_SUCCEEDED(hr)) parser->root->queryType = WQL_QUERY_SELECT;
        break;
    case WQL_TOK_INSERT:
    case WQL_TOK_UPDATE:
        Next(parser);
        hr = SYNTAX_ERROR;
        break;
    case WQL_TOK_DELETE:
        if (!Next(parser)) return SYNTAX_ERROR;
        hr = ParseDelete(parser);
        if (WU_SUCCEEDED(hr)) parser->root->queryType = WQL_QUERY_DELETE;
        break;
    case WQL_TOK_ASSOCIATORS:
    case WQL_TOK_REFERENCES:
        hr = ParseAssocQuery(parser);
        if (WU_SUCCEEDED(hr)) parser->root->queryType = WQL_QUERY_ASSOC;
        break;
    default:
        hr = SYNTAX_ERROR;
        break;
    }
    if (parser->lexer.outOfMemory && WU_SUCCEEDED(hr)) hr = NO_MEMORY;
    return hr;
}

/*===========================================================================
  The RPN analysis (WMIQ_ANALYSIS_RPN_SEQUENCE). Allocated with WuAlloc: it
  outlives the parse and is released with FreeMemory.
===========================================================================*/
static void FreeQualifiedName(SWbemQueryQualifiedName *name)
{
    ULONG i;
    if (name == NULL) return;
    if (name->m_ppszNameList != NULL) {
        for (i = 0; i < name->m_uNameListSize; i++) WuFree((void *)name->m_ppszNameList[i]);
        WuFree(name->m_ppszNameList);
    }
    WuFree(name->m_pbArrayElUsed);
    WuFree(name->m_puArrayIndex);
    WuFree(name);
}

static void FreeRpnToken(SWbemRpnQueryToken *token)
{
    if (token == NULL) return;
    FreeQualifiedName(token->m_pRightIdent);
    FreeQualifiedName(token->m_pLeftIdent);
    if (token->m_uConstApparentType == WU_VT_LPWSTR)  WuFree((void *)token->m_Const.m_pszStrVal);
    if (token->m_uConst2ApparentType == WU_VT_LPWSTR) WuFree((void *)token->m_Const2.m_pszStrVal);
    WuFree((void *)token->m_pszRightFunc);
    WuFree((void *)token->m_pszLeftFunc);
    WuFree(token);
}

static void FreeStringArray(ULONG count, LPCWSTR *strings)
{
    ULONG i;
    if (strings == NULL) return;
    for (i = 0; i < count; i++) WuFree((void *)strings[i]);
    WuFree(strings);
}

static void FreeRpn(SWbemRpnEncodedQuery *rpn)
{
    ULONG i;
    if (rpn == NULL) return;
    if (rpn->m_ppSelectList != NULL) {
        for (i = 0; i < rpn->m_uSelectListSize; i++) FreeQualifiedName(rpn->m_ppSelectList[i]);
        WuFree(rpn->m_ppSelectList);
    }
    WuFree(rpn->m_puDetectedFeatures);
    WuFree((void *)rpn->m_pszOptionalFromPath);
    FreeStringArray(rpn->m_uFromListSize, rpn->m_ppszFromList);
    if (rpn->m_ppRpnWhereClause != NULL) {
        for (i = 0; i < rpn->m_uWhereClauseSize; i++) FreeRpnToken(rpn->m_ppRpnWhereClause[i]);
        WuFree(rpn->m_ppRpnWhereClause);
    }
    FreeStringArray(rpn->m_uOrderByListSize, rpn->m_ppszOrderByList);
    WuFree(rpn->m_uOrderDirectionEl);
    WuFree(rpn);
}

/* A name list of count names (copied; NULL entries stay NULL). */
static SWbemQueryQualifiedName *NewQualifiedName(ULONG count, WCHAR *const *names, BOOL *failed)
{
    SWbemQueryQualifiedName *name = (SWbemQueryQualifiedName *)WuAllocZero(sizeof(*name));
    ULONG i;
    if (name == NULL) { *failed = TRUE; return NULL; }
    name->m_uVersion = 1;
    name->m_uTokenType = 1;
    name->m_ppszNameList = (LPCWSTR *)WuAllocZero(count * sizeof(LPCWSTR));
    if (name->m_ppszNameList == NULL) { *failed = TRUE; FreeQualifiedName(name); return NULL; }
    name->m_uNameListSize = count;
    for (i = 0; i < count; i++) {
        name->m_ppszNameList[i] = WuStrDup(names[i]);
        if (name->m_ppszNameList[i] == NULL) { *failed = TRUE; FreeQualifiedName(name); return NULL; }
    }
    return name;
}

static SWbemQueryQualifiedName *QualifiedNameFromParts(const WQL_QUALIFIED_NAME *source, BOOL *failed)
{
    WCHAR *names[64];
    ULONG count = source->parts.count, i;
    WCHAR **allNames = names;
    SWbemQueryQualifiedName *name;
    if (count > 64) {
        allNames = (WCHAR **)WuAlloc(count * sizeof(WCHAR *));
        if (allNames == NULL) { *failed = TRUE; return NULL; }
    }
    for (i = 0; i < count; i++) allNames[i] = ((WQL_NAME_PART *)source->parts.items[i])->name;
    name = NewQualifiedName(count, allNames, failed);
    if (allNames != names) WuFree(allNames);
    return name;
}

/* The selected columns: "table.column" as two names, a complex name as all
   its parts. (Windows XP copies the parts of a complex name with a wrong
   indirection, so its names there are two characters of heap address --
   output nobody can use or depend on; the names themselves are given here,
   as XP's WHERE-clause analysis gives them.) */
static HRESULT BuildSelectList(const WQL_ROOT *root, SWbemRpnEncodedQuery *rpn)
{
    const WQL_LIST *columns = root->selectColumns;
    BOOL failed = FALSE;
    ULONG i;
    if (columns == NULL) return WBEM_E_INVALID_QUERY;
    rpn->m_ppSelectList = (SWbemQueryQualifiedName **)WuAllocZero(columns->count * sizeof(void *));
    if (rpn->m_ppSelectList == NULL) return NO_MEMORY;
    rpn->m_uSelectListSize = columns->count;
    for (i = 0; i < columns->count; i++) {
        const WQL_COLUMN_REF *column = (const WQL_COLUMN_REF *)columns->items[i];
        if (column->flags & WQL_FLAG_COMPLEX_NAME) {
            rpn->m_ppSelectList[i] = QualifiedNameFromParts(column->qualifiedName, &failed);
        } else {
            WCHAR *names[2];
            if (column->tableName != NULL) {
                names[0] = column->tableName;
                names[1] = column->columnName;
                rpn->m_ppSelectList[i] = NewQualifiedName(2, names, &failed);
            } else {
                names[0] = column->columnName;
                rpn->m_ppSelectList[i] = NewQualifiedName(1, names, &failed);
            }
        }
        if (failed) return NO_MEMORY;
    }
    return WU_S_OK;
}

static LPCWSTR *CopyStringList(const WQL_LIST *list)
{
    LPCWSTR *copy = (LPCWSTR *)WuAllocZero((list->count ? list->count : 1) * sizeof(LPCWSTR));
    ULONG i;
    if (copy == NULL) return NULL;
    for (i = 0; i < list->count; i++) {
        copy[i] = WuStrDup((const WCHAR *)list->items[i]);
        if (copy[i] == NULL) { FreeStringArray(list->count, copy); return NULL; }
    }
    return copy;
}

/* The classes: one (UNARY) or several (MULTIPLE) -- a join is not
   analysable. Windows XP fails a scoped FROM ([namespace] Class) with
   WBEM_E_OUT_OF_MEMORY: its code takes the successful copy of the namespace
   text for an allocation failure. That result is kept, so providers see
   what they saw on XP. */
static HRESULT BuildFromList(const WQL_ROOT *root, SWbemRpnEncodedQuery *rpn)
{
    const WQL_FROM *from = root->selectFrom;
    if (from == NULL) return WBEM_E_INVALID_QUERY;
    switch (from->kind) {
    case WQL_FROM_SCOPE:
        rpn->m_uFromTargetType |= WMIQ_RPN_FROM_PATH;
        return NO_MEMORY;
    case WQL_FROM_TABLE_LIST:
        rpn->m_uFromTargetType |= WMIQ_RPN_FROM_MULTIPLE;
        break;
    case WQL_FROM_TABLE:
        rpn->m_uFromTargetType |= WMIQ_RPN_FROM_UNARY;
        break;
    default:
        return WBEM_E_INVALID_QUERY;
    }
    rpn->m_ppszFromList = CopyStringList(&from->tables);
    if (rpn->m_ppszFromList == NULL) return NO_MEMORY;
    rpn->m_uFromListSize = from->tables.count;
    return WU_S_OK;
}

static ULONG RpnOperator(ULONG relOperator)
{
    switch (relOperator) {
    case WQL_TOK_EQ:       return WMIQ_RPN_OP_EQ;
    case WQL_TOK_NE:       return WMIQ_RPN_OP_NE;
    case WQL_TOK_GE:       return WMIQ_RPN_OP_GE;
    case WQL_TOK_LE:       return WMIQ_RPN_OP_LE;
    case WQL_TOK_LT:       return WMIQ_RPN_OP_LT;
    case WQL_TOK_GT:       return WMIQ_RPN_OP_GT;
    case WQL_TOK_LIKE:     return WMIQ_RPN_OP_LIKE;
    case WQL_TOK_ISA:      return WMIQ_RPN_OP_ISA;
    case WQL_TOK_ISNULL:   return WMIQ_RPN_OP_ISNULL;
    case WQL_TOK_NOT_NULL: return WMIQ_RPN_OP_ISNOTNULL;
    default:               return WMIQ_RPN_OP_UNDEFINED;   /* NOT LIKE, BETWEEN, IN, ... */
    }
}

/* One side's property as an RPN name, or NULL. */
static SWbemQueryQualifiedName *RpnSideName(const WQL_TYPED_EXPR *expr, BOOL leftSide, BOOL *failed)
{
    const WQL_QUALIFIED_NAME *complexName = leftSide ? expr->leftComplexName : expr->rightComplexName;
    WCHAR *table = leftSide ? expr->leftTable : expr->rightTable;
    WCHAR *column = leftSide ? expr->leftColumn : expr->rightColumn;
    WCHAR *names[2];
    if (complexName != NULL) return QualifiedNameFromParts(complexName, failed);
    if (column == NULL) return NULL;
    if (table == NULL) { names[0] = column; return NewQualifiedName(1, names, failed); }
    names[0] = table;
    names[1] = column;
    return NewQualifiedName(2, names, failed);
}

static void RpnConstant(const WQL_CONSTANT *constant, ULONG *type, SWbemRpnConst *value, BOOL *failed)
{
    value->m_uVal64 = 0;
    if (constant == NULL) { *type = WU_VT_NULL; return; }
    *type = constant->type;
    switch (constant->type) {
    case WU_VT_I4:     value->m_lLongVal = constant->value.i4; break;
    case WU_VT_UI4:    value->m_uLongVal = constant->value.ui4; break;
    case WU_VT_R8:     value->m_dblVal = constant->value.r8; break;
    case WU_VT_I8:     value->m_lVal64 = constant->value.i8; break;
    case WU_VT_UI8:    value->m_uVal64 = constant->value.ui8; break;
    case WU_VT_LPWSTR:
        value->m_pszStrVal = WuStrDup(constant->value.string);
        if (value->m_pszStrVal == NULL && constant->value.string != NULL) *failed = TRUE;
        break;
    default:
        break;
    }
}

static HRESULT BuildRpnToken(const WQL_EXPR *node, SWbemRpnQueryToken *token)
{
    const WQL_TYPED_EXPR *expr;
    BOOL failed = FALSE;
    const WCHAR *rightFunction;
    switch (node->kind) {
    case WQL_TOK_OR:  token->m_uTokenType = WMIQ_RPN_TOKEN_OR;  return WU_S_OK;
    case WQL_TOK_AND: token->m_uTokenType = WMIQ_RPN_TOKEN_AND; return WU_S_OK;
    case WQL_TOK_NOT: token->m_uTokenType = WMIQ_RPN_TOKEN_NOT; return WU_S_OK;
    case WQL_TOK_TYPED_EXPR: break;
    default: return WBEM_E_INVALID_QUERY;
    }
    expr = node->typed;
    if (expr == NULL) return WBEM_E_INVALID_QUERY;
    token->m_uTokenType = WMIQ_RPN_TOKEN_EXPRESSION;
    token->m_uOperator = RpnOperator(expr->relOperator);
    token->m_pLeftIdent = RpnSideName(expr, TRUE, &failed);
    token->m_pRightIdent = RpnSideName(expr, FALSE, &failed);
    RpnConstant(expr->constant, &token->m_uConstApparentType, &token->m_Const, &failed);
    RpnConstant(expr->constant2, &token->m_uConst2ApparentType, &token->m_Const2, &failed);
    token->m_pszLeftFunc = WuStrDup(expr->leftFunction);
    if (expr->leftFunction != NULL && token->m_pszLeftFunc == NULL) failed = TRUE;
    rightFunction = expr->rightFunction != NULL ? expr->rightFunction : expr->constantFunction;
    token->m_pszRightFunc = WuStrDup(rightFunction);
    if (rightFunction != NULL && token->m_pszRightFunc == NULL) failed = TRUE;
    if (failed) return NO_MEMORY;
    if (token->m_pLeftIdent != NULL)   token->m_uSubexpressionShape |= WMIQ_RPN_LEFT_PROPERTY_NAME;
    if (token->m_pRightIdent != NULL)  token->m_uSubexpressionShape |= WMIQ_RPN_RIGHT_PROPERTY_NAME;
    if (expr->constant != NULL)        token->m_uSubexpressionShape |= WMIQ_RPN_CONST;
    if (expr->constant2 != NULL)       token->m_uSubexpressionShape |= WMIQ_RPN_CONST2;
    if (token->m_pszLeftFunc != NULL)  token->m_uSubexpressionShape |= WMIQ_RPN_LEFT_FUNCTION;
    if (token->m_pszRightFunc != NULL) token->m_uSubexpressionShape |= WMIQ_RPN_RIGHT_FUNCTION;
    if (token->m_uOperator != WMIQ_RPN_OP_UNDEFINED) token->m_uSubexpressionShape |= WMIQ_RPN_RELOP;
    return WU_S_OK;
}

/* The WHERE tree in reverse Polish order: left, right, node. */
static BOOL FlattenWhere(const WQL_EXPR *node, WU_POINTER_ARRAY *sequence)
{
    if (node == NULL) return TRUE;
    return FlattenWhere(node->left, sequence) && FlattenWhere(node->right, sequence) &&
           WuArrayAppend(sequence, (void *)node);
}

static HRESULT BuildRpn(const WQL_PARSER *parser, SWbemRpnEncodedQuery **result)
{
    const WQL_ROOT *root = parser->root;
    SWbemRpnEncodedQuery *rpn = (SWbemRpnEncodedQuery *)WuAllocZero(sizeof(*rpn));
    WU_POINTER_ARRAY sequence;
    BOOL onlyEqualities = TRUE, sawExpression = FALSE, sawOrOrNot = FALSE;
    HRESULT hr;
    ULONG i;

    *result = NULL;
    if (rpn == NULL) return NO_MEMORY;
    rpn->m_uVersion = 1;
    rpn->m_uParsedFeatureMask = parser->featureMask;
    hr = BuildSelectList(root, rpn);
    if (WU_SUCCEEDED(hr)) hr = BuildFromList(root, rpn);
    if (WU_FAILED(hr)) { FreeRpn(rpn); return hr; }

    WuArrayInit(&sequence);
    if (!FlattenWhere(root->selectWhere, &sequence)) { WuArrayFree(&sequence); FreeRpn(rpn); return NO_MEMORY; }
    if (sequence.count != 0) {
        rpn->m_ppRpnWhereClause = (SWbemRpnQueryToken **)WuAllocZero(sequence.count * sizeof(void *));
        if (rpn->m_ppRpnWhereClause == NULL) { WuArrayFree(&sequence); FreeRpn(rpn); return NO_MEMORY; }
        rpn->m_uWhereClauseSize = sequence.count;
    }
    for (i = 0; i < sequence.count; i++) {
        SWbemRpnQueryToken *token = (SWbemRpnQueryToken *)WuAllocZero(sizeof(*token));
        if (token == NULL) { hr = NO_MEMORY; break; }
        token->m_uVersion = 1;
        hr = BuildRpnToken((const WQL_EXPR *)sequence.items[i], token);
        if (WU_FAILED(hr)) { FreeRpnToken(token); break; }
        rpn->m_ppRpnWhereClause[i] = token;
        if (token->m_uTokenType == WMIQ_RPN_TOKEN_EXPRESSION) {
            if (token->m_uOperator != WMIQ_RPN_OP_EQ) onlyEqualities = FALSE;
            sawExpression = TRUE;
        } else if (token->m_uTokenType != WMIQ_RPN_TOKEN_AND) {
            sawOrOrNot = TRUE;
        }
        if (token->m_pRightIdent != NULL && token->m_pLeftIdent != NULL)
            rpn->m_uParsedFeatureMask |= WMIQ_RPNF_PROP_TO_PROP_TESTS;
    }
    WuArrayFree(&sequence);
    if (WU_FAILED(hr)) { FreeRpn(rpn); return hr; }
    if (onlyEqualities && sawExpression) rpn->m_uParsedFeatureMask |= WMIQ_RPNF_EQUALITY_TESTS_ONLY;
    rpn->m_uParsedFeatureMask |= sawOrOrNot ? WMIQ_RPNF_QUERY_IS_DISJUNCTIVE : WMIQ_RPNF_QUERY_IS_CONJUNCTIVE;
    *result = rpn;
    return WU_S_OK;
}

/*===========================================================================
  IWbemQuery.
===========================================================================*/
#define WU_QUERY_MAX_FEATURES 40

struct _WU_QUERY {
    const WU_QUERY_VTBL *lpVtbl;
    LONG volatile        referenceCount;
    WQL_PARSER          *parser;                /* NULL until Parse / after Empty */
    ULONG                featureCount;
    ULONG                features[WU_QUERY_MAX_FEATURES];
};

static HRESULT WINAPI QueryQueryInterface(WU_QUERY *self, WU_REFGUID iid, void **object)
{
    *object = NULL;
    if (!WuGuidEqual(iid, &WU_IID_IUnknown) && !WuGuidEqual(iid, &WU_IID_IWbemQuery) &&
        !WuGuidEqual(iid, &WU_IID_IWbemQueryXp))
        return WU_E_NOINTERFACE;
    *object = self;
    self->lpVtbl->AddRef(self);
    return WU_S_OK;
}

static ULONG WINAPI QueryAddRef(WU_QUERY *self)
{
    InterlockedIncrement(&self->referenceCount);
    return (ULONG)self->referenceCount;
}

static ULONG WINAPI QueryRelease(WU_QUERY *self)
{
    LONG remaining = InterlockedDecrement(&self->referenceCount);
    if (remaining != 0) return (ULONG)remaining;
    self->lpVtbl->Empty(self);
    WuFree(self);
    WuObjectDestroyed();
    return 0;
}

/* Forget the parse (analyses already handed out stay valid). */
static HRESULT WINAPI QueryEmpty(WU_QUERY *self)
{
    EnterCriticalSection(&g_queryLock);
    ParserDestroy(self->parser);
    self->parser = NULL;
    LeaveCriticalSection(&g_queryLock);
    return WU_S_OK;
}

/* Recorded only (as on XP, which offers no feature tests). */
static HRESULT WINAPI QuerySetLanguageFeatures(WU_QUERY *self, ULONG flags, ULONG count, ULONG *features)
{
    ULONG i;
    (void)flags;
    EnterCriticalSection(&g_queryLock);
    for (i = 0; i < count && i < WU_QUERY_MAX_FEATURES && features != NULL; i++) self->features[i] = features[i];
    self->featureCount = i;
    LeaveCriticalSection(&g_queryLock);
    return WU_S_OK;
}

static HRESULT WINAPI QueryTestLanguageFeatures(WU_QUERY *self, ULONG flags, ULONG *count, ULONG *features)
{
    (void)self; (void)flags; (void)count; (void)features;
    return WU_E_NOTIMPL;
}

/* Parse a WQL ("WQL" or "SQL", any case) statement. A failed parse is kept
   too: GetAnalysis then offers only the query text. */
static HRESULT WINAPI QueryParse(WU_QUERY *self, LPCWSTR language, LPCWSTR query, ULONG flags)
{
    static const WCHAR kWql[] = { 'W','Q','L', 0 };
    static const WCHAR kSql[] = { 'S','Q','L', 0 };
    HRESULT hr;
    (void)flags;
    if (language == NULL || (WuStrCompareNoCase(language, kWql) != 0 && WuStrCompareNoCase(language, kSql) != 0))
        return WBEM_E_INVALID_PARAMETER;
    if (query == NULL || query[0] == 0) return WBEM_E_INVALID_PARAMETER;
    EnterCriticalSection(&g_queryLock);
    self->lpVtbl->Empty(self);
    self->parser = ParserCreate(query);
    hr = self->parser != NULL ? ParserParse(self->parser) : WBEM_E_OUT_OF_MEMORY;
    LeaveCriticalSection(&g_queryLock);
    return hr;
}

static HRESULT WINAPI QueryGetAnalysis(WU_QUERY *self, ULONG type, ULONG flags, void **analysis)
{
    WQL_ROOT *root;
    HRESULT hr = WU_S_OK;
    (void)flags;
    EnterCriticalSection(&g_queryLock);
    if (self->parser == NULL || self->parser->root == NULL) {
        LeaveCriticalSection(&g_queryLock);
        return WBEM_E_INVALID_OPERATION;
    }
    if (analysis == NULL) { LeaveCriticalSection(&g_queryLock); return WBEM_E_INVALID_PARAMETER; }
    root = self->parser->root;
    switch (type) {
    case WMIQ_ANALYSIS_RPN_SEQUENCE: {
        SWbemRpnEncodedQuery *rpn;
        if (root->queryType != WQL_QUERY_SELECT) { hr = WBEM_E_INVALID_OPERATION; break; }
        hr = BuildRpn(self->parser, &rpn);
        if (WU_FAILED(hr)) break;
        if (!RegisterAnalysis(ANALYSIS_KIND_RPN, rpn)) {    /* not handed out unless FreeMemory knows it */
            FreeRpn(rpn);
            hr = WBEM_E_OUT_OF_MEMORY;
            break;
        }
        *analysis = rpn;
        break;
    }
    case WMIQ_ANALYSIS_RESERVED:
        *analysis = root;
        break;
    case WMIQ_ANALYSIS_ASSOC_QUERY:
        if (root->queryType != WQL_QUERY_ASSOC) { hr = WBEM_E_INVALID_OPERATION; break; }
        if (root->assocInfo == NULL) { hr = WBEM_E_INVALID_QUERY; break; }
        if (!RegisterAnalysis(ANALYSIS_KIND_ASSOC, root->assocInfo)) { hr = WBEM_E_OUT_OF_MEMORY; break; }
        *analysis = root->assocInfo;
        break;
    case WMIQ_ANALYSIS_QUERY_TEXT: {
        WCHAR *text = WuStrDup(self->parser->queryText);
        if (text == NULL || !RegisterAnalysis(ANALYSIS_KIND_TEXT, text)) {
            WuFree(text);
            hr = WBEM_E_OUT_OF_MEMORY;
            break;
        }
        *analysis = text;
        break;
    }
    default:
        hr = WBEM_E_INVALID_PARAMETER;
        break;
    }
    LeaveCriticalSection(&g_queryLock);
    return hr;
}

/* Release an analysis. The reserved analysis (the parse tree) is accepted
   and left alone; a pointer that was never handed out is refused. */
static HRESULT WINAPI QueryFreeMemory(WU_QUERY *self, void *memory)
{
    HRESULT hr = WBEM_E_NOT_FOUND;
    ULONG i;
    EnterCriticalSection(&g_queryLock);
    if (self->parser != NULL && memory == (void *)self->parser->root) {
        LeaveCriticalSection(&g_queryLock);
        return WU_S_OK;
    }
    EnterCriticalSection(&g_registryLock);
    for (i = 0; i < g_analysisRegistry.count; i++) {
        WU_ANALYSIS_RECORD *record = (WU_ANALYSIS_RECORD *)g_analysisRegistry.items[i];
        if (record->memory != memory) continue;
        if (record->kind == ANALYSIS_KIND_RPN)       FreeRpn((SWbemRpnEncodedQuery *)memory);
        else if (record->kind == ANALYSIS_KIND_TEXT) WuFree(memory);
        WuFree(record);
        WuArrayRemoveAt(&g_analysisRegistry, i);
        hr = WU_S_OK;
        break;
    }
    LeaveCriticalSection(&g_registryLock);
    LeaveCriticalSection(&g_queryLock);
    return hr;
}

static HRESULT WINAPI QueryGetQueryInfo(WU_QUERY *self, ULONG type, ULONG info, ULONG size, void *buffer)
{
    (void)self; (void)type; (void)info; (void)size; (void)buffer;
    return WU_E_NOTIMPL;
}

/* The eleventh slot of XP's table (no public name): one argument, S_OK. */
static HRESULT WINAPI QueryReserved(WU_QUERY *self, void *argument)
{
    (void)self; (void)argument;
    return WU_S_OK;
}

static const WU_QUERY_VTBL g_queryVtbl = {
    QueryQueryInterface, QueryAddRef, QueryRelease, QueryEmpty, QuerySetLanguageFeatures,
    QueryTestLanguageFeatures, QueryParse, QueryGetAnalysis, QueryFreeMemory, QueryGetQueryInfo, QueryReserved
};

HRESULT WuCreateQueryObject(WU_REFGUID iid, void **object)
{
    WU_QUERY *query = (WU_QUERY *)WuAllocZero(sizeof(*query));
    HRESULT hr;
    *object = NULL;
    if (query == NULL) return WU_E_OUTOFMEMORY;
    query->lpVtbl = &g_queryVtbl;
    query->referenceCount = 1;
    WuObjectCreated();
    hr = query->lpVtbl->QueryInterface(query, iid, object);
    query->lpVtbl->Release(query);
    return hr;
}
