/*===========================================================================
  exc_mofrender.c -- the Windows 2000 rendering of a WMI MOF file (see
                     exc_mofrender.h for what and why). Pure computation: no
                     Win32 calls and no allocation, so the same source builds
                     into ExCompat.dll and into the host unit test.
===========================================================================*/
#include "exc_mofrender.h"

/* ASCII lower-casing: MOF keywords, class and property names compare
   case-insensitively, and every one this scanner looks for is ASCII. */
static WCHAR ExcMofLower(WCHAR c)
{
    return (c >= 'A' && c <= 'Z') ? (WCHAR)(c + ('a' - 'A')) : c;
}

void ExcMofDescribe(EXC_MOF_TEXT *text, const BYTE *bytes, ULONG size)
{
    text->bytes = bytes;
    text->wide  = (size >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE);   /* UTF-16LE BOM */
    text->units = text->wide ? size / 2 : size;
}

/*---------------------------------------------------------------------------
  The MOF scanner. It understands just enough MOF lexical structure -- comments,
  string and character literals, identifiers, braces and semicolons -- to find
  the statements
      [qualifiers] instance of <class> [as $alias] { <property> = <value>; ... };
  of the registration classes, and what they assign. It looks nowhere else (in
  particular never at a property declared in a class, which reads "<type> <name>
  ..."). Keywords and names compare case-insensitively, as MOF defines them.
---------------------------------------------------------------------------*/
static WCHAR ExcMofUnit(const EXC_MOF_TEXT *text, ULONG index)
{
    if (index >= text->units) return 0;
    if (text->wide) return (WCHAR)(text->bytes[2 * index] | (text->bytes[2 * index + 1] << 8));
    return (WCHAR)text->bytes[index];
}

static BOOL ExcMofIsIdentifierStart(WCHAR c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' || c == '$';
}

static BOOL ExcMofIsIdentifierPart(WCHAR c)
{
    return ExcMofIsIdentifierStart(c) || (c >= '0' && c <= '9');
}

/* Skip white space and comments from 'index'; returns the next significant unit. */
static ULONG ExcMofSkipBlank(const EXC_MOF_TEXT *text, ULONG index)
{
    while (index < text->units) {
        WCHAR c = ExcMofUnit(text, index);
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v') {
            index++;
        } else if (c == '/' && ExcMofUnit(text, index + 1) == '/') {
            while (index < text->units && ExcMofUnit(text, index) != '\n') index++;
        } else if (c == '/' && ExcMofUnit(text, index + 1) == '*') {
            index += 2;
            while (index < text->units &&
                   !(ExcMofUnit(text, index) == '*' && ExcMofUnit(text, index + 1) == '/')) index++;
            index = (index < text->units) ? index + 2 : text->units;
        } else {
            break;
        }
    }
    return index;
}

/* Skip a string or character literal starting at its opening quote. */
static ULONG ExcMofSkipLiteral(const EXC_MOF_TEXT *text, ULONG index)
{
    WCHAR quote = ExcMofUnit(text, index++);
    while (index < text->units) {
        WCHAR c = ExcMofUnit(text, index++);
        if (c == '\\') index++;                     /* escaped character          */
        else if (c == quote) break;
        else if (c == '\n') break;                  /* unterminated: stop at line */
    }
    return index;
}

/* Case-insensitive (ASCII) comparison of an identifier in the text. */
static BOOL ExcMofIdentifierIs(const EXC_MOF_TEXT *text, ULONG first, ULONG end, const char *word)
{
    ULONG i;
    for (i = 0; first + i < end; i++) {
        if (word[i] == 0) return FALSE;
        if (ExcMofLower(ExcMofUnit(text, first + i)) != ExcMofLower((WCHAR)(BYTE)word[i])) return FALSE;
    }
    return word[i] == 0;
}

/* The next token at or behind 'index': an identifier, a literal, or one other
   character; its kind is MOF_END at the end of the text. */
typedef enum { MOF_END, MOF_IDENTIFIER, MOF_LITERAL, MOF_CHARACTER } EXC_MOF_KIND;
typedef struct _EXC_MOF_TOKEN {
    EXC_MOF_KIND kind;
    ULONG        first, end;
    WCHAR        character;                         /* its first */
} EXC_MOF_TOKEN;

static EXC_MOF_TOKEN ExcMofNext(const EXC_MOF_TEXT *text, ULONG index)
{
    EXC_MOF_TOKEN token;
    token.first = ExcMofSkipBlank(text, index);
    token.end = token.first;
    token.character = ExcMofUnit(text, token.first);
    token.kind = MOF_END;
    if (token.first >= text->units) return token;
    if (token.character == '"' || token.character == '\'') {
        token.kind = MOF_LITERAL;
        token.end = ExcMofSkipLiteral(text, token.first);
        if (token.end > text->units) token.end = text->units;       /* a backslash was the last character */
    } else if (ExcMofIsIdentifierStart(token.character)) {
        token.kind = MOF_IDENTIFIER;
        while (token.end < text->units && ExcMofIsIdentifierPart(ExcMofUnit(text, token.end))) token.end++;
    } else {
        token.kind = MOF_CHARACTER;
        token.end = token.first + 1;
    }
    return token;
}

static BOOL ExcMofIsCharacter(const EXC_MOF_TOKEN *token, WCHAR character)
{
    return token->kind == MOF_CHARACTER && token->character == character;
}

static BOOL ExcMofIsWord(const EXC_MOF_TEXT *text, const EXC_MOF_TOKEN *token, const char *word)
{
    return token->kind == MOF_IDENTIFIER && ExcMofIdentifierIs(text, token->first, token->end, word);
}

/*---------------------------------------------------------------------------
  What Windows XP added.
---------------------------------------------------------------------------*/
typedef struct _EXC_MOF_PROPERTY {
    const char *name;
    BOOL        isString;                           /* its value is one string or several in a row */
} EXC_MOF_PROPERTY;

static const EXC_MOF_PROPERTY kProviderProperties[] = {
    { "HostingModel", TRUE }, { "SecurityDescriptor", TRUE }, { "Version", FALSE }, { "Concurrency", FALSE },
    { "Enabled", FALSE }, { "SupportsSendStatus", FALSE }, { "SupportsExplicitShutdown", FALSE },
    { "SupportsExtendedStatus", FALSE }, { "SupportsThrottling", FALSE }, { "SupportsQuotas", FALSE },
    { "SupportsShutdown", FALSE }, { "OperationTimeoutInterval", TRUE }, { "InitializationTimeoutInterval", TRUE },
    { NULL, FALSE }
};
static const EXC_MOF_PROPERTY kInstanceProperties[] = {
    { "SupportsBatching", FALSE }, { "SupportsTransactions", FALSE }, { NULL, FALSE }
};
static const EXC_MOF_PROPERTY kClassProperties[] = {
    { "SupportsBatching", FALSE }, { "SupportsTransactions", FALSE }, { "Version", FALSE }, { "CacheRefreshInterval", TRUE },
    { "PerUserSchema", FALSE }, { "ReSynchroniseOnNamespaceOpen", FALSE }, { NULL, FALSE }
};

static const struct { const char *className; const EXC_MOF_PROPERTY *added; BOOL isProvider; } kRegistrations[] = {
    { "__Win32Provider", kProviderProperties, TRUE },
    { "__InstanceProviderRegistration", kInstanceProperties, FALSE },
    { "__ClassProviderRegistration", kClassProperties, FALSE },
};
#define REGISTRATION_CLASSES (sizeof(kRegistrations) / sizeof(kRegistrations[0]))

/* For a provider in a program of its own: the class with Windows XP's properties, the
   name of it, and the class of the host that asks the program
   (modules/exwmiprv/exwmiprv_decoupled.c). ImpersonationLevel: Windows 2000's service is
   to tell the host who asks, as Windows XP's always does. */
static const char kDecoupledPrefix[] = "Decoupled:";
static const char kXpProviderName[] = "ExWrapper_XpProvider";
static const char kXpProviderClass[] =
    "class ExWrapper_XpProvider : __Win32Provider { string HostingModel; string SecurityDescriptor; uint32 Version; "
    "sint32 Concurrency; boolean Enabled; boolean SupportsSendStatus; boolean SupportsExplicitShutdown; "
    "boolean SupportsExtendedStatus; boolean SupportsThrottling; boolean SupportsQuotas; boolean SupportsShutdown; "
    "datetime OperationTimeoutInterval; datetime InitializationTimeoutInterval; "
    "[Override(\"ImpersonationLevel\")] sint32 ImpersonationLevel = 1; }; ";
static const char kHostClassId[] = "{54D8502C-527D-43F7-A506-A9DA075E229C}";
static const char kDecoupledHost[] = " CLSID = \"{54D8502C-527D-43F7-A506-A9DA075E229C}\";";

/*---------------------------------------------------------------------------
  One registration.
---------------------------------------------------------------------------*/
/* Whether a literal's content begins with an (ASCII) text. */
static BOOL ExcMofLiteralBeginsWith(const EXC_MOF_TEXT *text, const EXC_MOF_TOKEN *literal, const char *beginning)
{
    ULONG index;
    for (index = 0; beginning[index] != 0; index++) {
        if (literal->first + 1 + index >= literal->end) return FALSE;
        if (ExcMofLower(ExcMofUnit(text, literal->first + 1 + index)) != ExcMofLower((WCHAR)(BYTE)beginning[index])) return FALSE;
    }
    return TRUE;
}

/* If "<name> = <value> ;" starts at 'name', the index just past the semicolon, and in
   'value' the first token of the value; otherwise 0. A value has no braces but in
   pairs. */
static ULONG ExcMofAssignmentEnd(const EXC_MOF_TEXT *text, const EXC_MOF_TOKEN *name, EXC_MOF_TOKEN *value, BOOL *isString)
{
    EXC_MOF_TOKEN token = ExcMofNext(text, name->end);
    ULONG depth = 0;
    if (name->kind != MOF_IDENTIFIER || !ExcMofIsCharacter(&token, '=')) return 0;
    token = *value = ExcMofNext(text, token.end);
    *isString = token.kind == MOF_LITERAL;
    for (; token.kind != MOF_END; token = ExcMofNext(text, token.end)) {
        if (ExcMofIsCharacter(&token, ';')) return depth == 0 && token.first != value->first ? token.end : 0;
        if (token.kind != MOF_LITERAL) *isString = FALSE;
        if (ExcMofIsCharacter(&token, '{')) depth++;
        if (ExcMofIsCharacter(&token, '}') && depth-- == 0) return 0;       /* the instance ends without a semicolon */
    }
    return 0;
}

/* Where the block that opens at 'open' ends: its closing brace, or MOF_END. */
static EXC_MOF_TOKEN ExcMofBlockEnd(const EXC_MOF_TEXT *text, const EXC_MOF_TOKEN *open)
{
    EXC_MOF_TOKEN token = ExcMofNext(text, open->end);
    ULONG depth = 1;
    for (; token.kind != MOF_END; token = ExcMofNext(text, token.end)) {
        if (ExcMofIsCharacter(&token, '{') && ++depth > EXC_MOF_MAX_NESTING) token.end = text->units;
        if (ExcMofIsCharacter(&token, '}') && --depth == 0) break;
    }
    return token;
}

static BOOL ExcMofIsAdded(const EXC_MOF_TEXT *text, const EXC_MOF_TOKEN *name, const EXC_MOF_PROPERTY *added, BOOL isString)
{
    for (; added->name != NULL; added++)
        if (ExcMofIsWord(text, name, added->name)) return isString || !added->isString;
    return FALSE;
}

typedef struct _EXC_MOF_EDIT_LIST { EXC_MOF_EDIT *edits; ULONG count; BOOL isFull; } EXC_MOF_EDIT_LIST;

static void ExcMofAddEdit(EXC_MOF_EDIT_LIST *list, ULONG first, ULONG end, const char *insert)
{
    EXC_MOF_EDIT *edit;
    if (list->count == EXC_MOF_MAX_EDITS) {
        list->isFull = TRUE;
        return;
    }
    edit = &list->edits[list->count++];
    edit->first = first;
    edit->end = end;
    edit->insert = insert;
}

/* The changes for one instance of a registration class. 'statement' is where its
   statement begins, 'open' and 'close' are its braces. */
static void ExcMofEditRegistration(const EXC_MOF_TEXT *text, ULONG statement, const EXC_MOF_TOKEN *className, ULONG which,
                                   const EXC_MOF_TOKEN *open, const EXC_MOF_TOKEN *close, EXC_MOF_EDIT_LIST *list)
{
    ULONG start = list->count, index, assignmentEnd, otherClass = 0, otherClassEnd = 0;
    BOOL hasClass = FALSE, isDecoupled = FALSE, isString;
    EXC_MOF_TOKEN name, value;

    for (index = open->end; (name = ExcMofNext(text, index)).first < close->first; index = assignmentEnd) {
        assignmentEnd = ExcMofAssignmentEnd(text, &name, &value, &isString);
        if (assignmentEnd == 0) {                   /* not a statement of ours: to the next one */
            EXC_MOF_TOKEN token = name;
            while (token.first < close->first && !ExcMofIsCharacter(&token, ';')) {
                if (ExcMofIsCharacter(&token, '{')) token = ExcMofBlockEnd(text, &token);
                token = ExcMofNext(text, token.end);
                if (token.kind == MOF_END) return;
            }
            assignmentEnd = token.end;
            continue;
        }
        if (ExcMofIsWord(text, &name, "CLSID")) {
            hasClass = TRUE;
            if (!ExcMofLiteralBeginsWith(text, &value, kHostClassId)) {
                otherClass = name.first;
                otherClassEnd = assignmentEnd;
            }
        }
        if (kRegistrations[which].isProvider && isString && ExcMofIsWord(text, &name, "HostingModel") &&
            ExcMofLiteralBeginsWith(text, &value, kDecoupledPrefix)) isDecoupled = TRUE;
        if (ExcMofIsAdded(text, &name, kRegistrations[which].added, isString)) ExcMofAddEdit(list, name.first, assignmentEnd, NULL);
    }
    if (!isDecoupled) return;
    list->count = start;                            /* its properties stay: its class gets them */
    ExcMofAddEdit(list, statement, statement, kXpProviderClass);
    ExcMofAddEdit(list, className->first, className->end, kXpProviderName);
    if (!hasClass) ExcMofAddEdit(list, open->end, open->end, kDecoupledHost);
    if (otherClassEnd != 0) ExcMofAddEdit(list, otherClass, otherClassEnd, kDecoupledHost);
}

/* The end of a directive that begins with '#': "#pragma autorecover",
   "#pragma namespace("...")", "#include "file"". */
static ULONG ExcMofDirectiveEnd(const EXC_MOF_TEXT *text, const EXC_MOF_TOKEN *mark)
{
    EXC_MOF_TOKEN word = ExcMofNext(text, mark->end), token;
    BOOL isPragma = ExcMofIsWord(text, &word, "pragma");
    if (word.kind != MOF_IDENTIFIER) return mark->end;
    token = ExcMofNext(text, word.end);
    if (isPragma && token.kind == MOF_IDENTIFIER) {
        word = token;
        token = ExcMofNext(text, word.end);
    }
    if (!isPragma && token.kind == MOF_LITERAL) return token.end;
    if (!ExcMofIsCharacter(&token, '(')) return word.end;
    while (token.kind != MOF_END && !ExcMofIsCharacter(&token, ')')) token = ExcMofNext(text, token.end);
    return token.end;
}

ULONG ExcMofFindEdits(const EXC_MOF_TEXT *text, EXC_MOF_EDIT *edits)
{
    EXC_MOF_EDIT_LIST list = { NULL, 0, FALSE };
    EXC_MOF_TOKEN token, className, open, close;
    ULONG index = text->wide && ExcMofUnit(text, 0) == 0xFEFF ? 1 : 0;      /* behind the byte-order mark */
    ULONG statement = 0, which;
    BOOL isInStatement = FALSE;

    list.edits = edits;
    for (; (token = ExcMofNext(text, index)).kind != MOF_END; index = token.end) {
        if (ExcMofIsCharacter(&token, '#')) {
            token.end = ExcMofDirectiveEnd(text, &token);
            isInStatement = FALSE;
            continue;
        }
        if (ExcMofIsCharacter(&token, ';')) {
            isInStatement = FALSE;
            continue;
        }
        if (!isInStatement) statement = token.first;
        isInStatement = TRUE;
        if (ExcMofIsCharacter(&token, '{')) {                               /* what a class or another instance holds */
            token = ExcMofBlockEnd(text, &token);
            if (token.kind == MOF_END) break;
            continue;
        }
        if (!ExcMofIsWord(text, &token, "instance")) continue;
        className = ExcMofNext(text, token.end);
        if (!ExcMofIsWord(text, &className, "of")) continue;
        className = ExcMofNext(text, className.end);
        open = ExcMofNext(text, className.end);
        if (ExcMofIsWord(text, &open, "as")) open = ExcMofNext(text, ExcMofNext(text, open.end).end);
        if (className.kind != MOF_IDENTIFIER || !ExcMofIsCharacter(&open, '{')) continue;
        close = ExcMofBlockEnd(text, &open);
        if (close.kind == MOF_END) break;
        for (which = 0; which < REGISTRATION_CLASSES; which++)
            if (ExcMofIsWord(text, &className, kRegistrations[which].className))
                ExcMofEditRegistration(text, statement, &className, which, &open, &close, &list);
        token = close;
    }
    return list.isFull ? 0 : list.count;
}

/*---------------------------------------------------------------------------
  The changed text.
---------------------------------------------------------------------------*/
static ULONG ExcMofLength(const char *insert)
{
    ULONG length = 0;
    while (insert != NULL && insert[length] != 0) length++;
    return length;
}

ULONG ExcMofRenderingBytes(const EXC_MOF_TEXT *text, const EXC_MOF_EDIT *edits, ULONG editCount)
{
    ULONG units = text->units, edit;
    for (edit = 0; edit < editCount; edit++) units += ExcMofLength(edits[edit].insert);
    return units * (text->wide ? 2 : 1);
}

static ULONG ExcMofWriteUnit(const EXC_MOF_TEXT *text, BYTE *output, ULONG written, WCHAR unit)
{
    output[written++] = (BYTE)unit;
    if (text->wide) output[written++] = (BYTE)(unit >> 8);
    return written;
}

ULONG ExcMofRender(const EXC_MOF_TEXT *text, const EXC_MOF_EDIT *edits, ULONG editCount, BYTE *output)
{
    ULONG written = 0, index = 0, edit;
    for (edit = 0; edit <= editCount; edit++) {
        ULONG keepEnd = edit < editCount ? edits[edit].first : text->units;
        const char *insert = edit < editCount ? edits[edit].insert : NULL;
        while (index < keepEnd) written = ExcMofWriteUnit(text, output, written, ExcMofUnit(text, index++));
        if (edit == editCount) break;
        while (insert != NULL && *insert != 0) written = ExcMofWriteUnit(text, output, written, (WCHAR)(BYTE)*insert++);
        for (; index < edits[edit].end; index++) {
            WCHAR unit = ExcMofUnit(text, index);
            if (unit == '\r' || unit == '\n') written = ExcMofWriteUnit(text, output, written, unit);
        }
    }
    return written;
}
