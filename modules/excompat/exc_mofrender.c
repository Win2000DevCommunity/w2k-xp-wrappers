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
  each statement of the form
      HostingModel = "<string>" ["<string>" ...] ;
  that sits directly inside an "instance of __Win32Provider [as $alias] { }"
  block, and nowhere else (in particular never a property declared in a class,
  which reads "<type> HostingModel ..."). Keywords and class names compare
  case-insensitively, as MOF defines them.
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

/* If a "HostingModel = <strings> ;" assignment starts at the identifier
   [first, end), return the index just past its semicolon; otherwise 0. */
static ULONG ExcMofHostingModelAssignmentEnd(const EXC_MOF_TEXT *text, ULONG first, ULONG end)
{
    ULONG index, strings = 0;
    if (!ExcMofIdentifierIs(text, first, end, "HostingModel")) return 0;
    index = ExcMofSkipBlank(text, end);
    if (ExcMofUnit(text, index) != '=') return 0;
    index = ExcMofSkipBlank(text, index + 1);
    while (index < text->units && ExcMofUnit(text, index) == '"') {   /* "a" "b" concatenates */
        index = ExcMofSkipBlank(text, ExcMofSkipLiteral(text, index));
        strings++;
    }
    if (strings == 0 || ExcMofUnit(text, index) != ';') return 0;
    return index + 1;
}

/* Find every HostingModel assignment inside an "instance of __Win32Provider"
   block. Returns the number of spans stored (0 = leave the file as it is). If
   the file holds more than EXC_MOF_MAX_REMOVALS of them, or nests deeper than
   the scanner tracks, it returns 0 too: it never hands out a partial rendering. */
ULONG ExcMofFindHostingModelAssignments(const EXC_MOF_TEXT *text, EXC_MOF_SPAN *spans)
{
    BOOL  providerBlock[EXC_MOF_MAX_NESTING];  /* per open brace: inside the provider instance? */
    ULONG depth = 0, found = 0, index = 0;
    ULONG instanceStage = 0;                   /* 0 none, 1 "instance", 2 "instance of", 3 + name */
    BOOL  providerNamed = FALSE;               /* the class after "instance of" is __Win32Provider */
    BOOL  statementStart = TRUE;

    if (text->wide && ExcMofUnit(text, 0) == 0xFEFF) index = 1;      /* byte-order mark */
    while ((index = ExcMofSkipBlank(text, index)) < text->units) {
        WCHAR c = ExcMofUnit(text, index);
        if (c == '"' || c == '\'') {
            index = ExcMofSkipLiteral(text, index);
            statementStart = FALSE;
        } else if (ExcMofIsIdentifierStart(c)) {
            ULONG first = index, end, assignmentEnd;
            while (index < text->units && ExcMofIsIdentifierPart(ExcMofUnit(text, index))) index++;
            end = index;
            if (statementStart && depth > 0 && providerBlock[depth - 1] &&
                (assignmentEnd = ExcMofHostingModelAssignmentEnd(text, first, end)) != 0) {
                if (found == EXC_MOF_MAX_REMOVALS) return 0;
                spans[found].first = first;
                spans[found].end   = assignmentEnd;
                found++;
                index = assignmentEnd;
                statementStart = TRUE;             /* the next statement follows */
                continue;
            }
            if (instanceStage == 0 && ExcMofIdentifierIs(text, first, end, "instance")) {
                instanceStage = 1;
            } else if (instanceStage == 1 && ExcMofIdentifierIs(text, first, end, "of")) {
                instanceStage = 2;
            } else if (instanceStage == 2) {
                providerNamed = ExcMofIdentifierIs(text, first, end, "__Win32Provider");
                instanceStage = 3;
            } else if (instanceStage != 3) {
                instanceStage = 0;                 /* "as $alias" may follow the name */
            }
            statementStart = FALSE;
        } else if (c == '{') {
            if (depth == EXC_MOF_MAX_NESTING) return 0;
            providerBlock[depth++] = (instanceStage == 3 && providerNamed);
            instanceStage = 0;
            providerNamed = FALSE;
            statementStart = TRUE;
            index++;
        } else if (c == '}') {
            if (depth > 0) depth--;
            statementStart = FALSE;
            index++;
        } else if (c == ';') {
            instanceStage = 0;
            providerNamed = FALSE;
            statementStart = TRUE;
            index++;
        } else {
            if (c != '$') instanceStage = (instanceStage == 3) ? 3 : 0;
            statementStart = FALSE;
            index++;
        }
    }
    return found;
}

/* Render 'content' without the given spans into 'output' (at least as large),
   keeping every line break inside a removed span so line numbers do not move.
   Returns the rendering's size in bytes. */
ULONG ExcMofRender(const EXC_MOF_TEXT *text, const EXC_MOF_SPAN *spans, ULONG spanCount,
                          BYTE *output)
{
    ULONG unitBytes = text->wide ? 2 : 1, written = 0, index = 0, span, b;
    for (span = 0; span <= spanCount; span++) {
        ULONG keepEnd = (span < spanCount) ? spans[span].first : text->units;
        for (b = index * unitBytes; b < keepEnd * unitBytes; b++) output[written++] = text->bytes[b];
        if (span == spanCount) break;
        for (index = spans[span].first; index < spans[span].end; index++) {
            WCHAR c = ExcMofUnit(text, index);
            if (c == '\r' || c == '\n')
                for (b = 0; b < unitBytes; b++) output[written++] = text->bytes[index * unitBytes + b];
        }
        index = spans[span].end;
    }
    return written;
}

