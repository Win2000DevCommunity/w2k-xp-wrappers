/*===========================================================================
  exnls_findnls.c -- FindNLSString and FindNLSStringEx: Windows Vista's
                     linguistic string search, over Windows 2000's sorting
                     weights.

  FindNLSString(Ex) finds a string inside another the way the locale's
  sorting sees text: "e" + U+0301 is found where "e" with acute is, "ae" where
  U+00E6 is, and with NORM_IGNORECASE / NORM_IGNORENONSPACE /
  NORM_IGNORESYMBOLS ... what those flags make equal. It is what .NET 4's
  CompareInfo.IndexOf / LastIndexOf / IsPrefix / IsSuffix call on Windows
  Vista and later.

  The search is a port of Windows Vista SP2's own (kernel32 6.0.6002.18005,
  read with Microsoft's symbols): FindNLSString (77E3FB9B) and
  FindNLSStringEx (77E40233) check the arguments and the locale, and
  FindNLSStringWorker (77E3FC15) checks the flags and picks one of four
  searches -- FindFirstIndexOfString (77E3FE63, FIND_FROMSTART),
  FindLastIndexOfString (77E3E0D7, FIND_FROMEND), FindIfIsPrefix (77E400A0,
  FIND_STARTSWITH) and FindIfIsSuffix (77E3E38C, FIND_ENDSWITH). The first
  two try each starting position of the source in turn and walk the source
  and the value forward from it, one sorting element at a time, until the
  value is used up (a match) or an element differs. An element is one
  character's weight, or a compression's (two or three characters that sort
  as one), or one character of an expansion (one character that sorts as
  two); characters a flag makes ignorable are passed over; combining marks
  add their diacritic weights to the character before them; Japanese repeat
  and length marks take their weight from the kana before them.

  The weights are Windows 2000's own: every table this module reads is the
  one Windows 2000's CompareStringW reads for the locale in this process
  (exnls_sorttables.c) -- so FindNLSString finds exactly what
  CompareStringW calls equal, on every locale Windows 2000 sorts, the
  language editions' own locales included. Windows Vista's sorting data is
  laid out the same way (the weight of a character is the same four bytes,
  the compression and expansion tables hold the same records), so Vista's
  engine reads Windows 2000's tables without translation, with three
  differences of format that this port follows:

    * a character that begins a compression is marked by the two high bits
      of its case weight in both; Windows 2000 has compressions of two and
      three characters (0x80 / 0xC0), Vista also of four to eight (its
      0x80 / 0xC0 add those lengths to 0x40's two and three). On Windows
      2000's tables every marked character therefore tries the
      three-character compressions, then the two-character ones -- Vista's
      order. (In Windows 2000's sorttbls.nls every three-character
      compression begins with a 0xC0 character, so this is also exactly
      what Windows 2000's CompareStringW tries.)
    * Vista's compression tables are sorted and searched by halves; Windows
      2000's are in no order, and are searched from the start as Windows
      2000's CompareStringW searches them (no table holds an entry twice, so
      the entry found is the same).
    * an expansion character keeps its entry number in the alphanumeric
      weight in Windows 2000's tables, in the diacritic weight in Vista's.
      Vista reads it after applying the comparison flags' mask, so under
      NORM_IGNORENONSPACE (which clears the diacritic weight) every
      expansion character reads entry 0 ("AE") on Vista; nothing clears the
      alphanumeric weight, so here a character always expands to its own
      entry, as Windows 2000's CompareStringW expands it.

  Windows 2000's tables give no character the script members Vista uses for
  old Hangul jamo (4) and for its CJK Extension A ideographs (5) -- none in
  sortkey.nls, sorttbls.nls or the six ideograph files (big5, bopomofo, ksc,
  prc, prcp, xjis) -- so Vista's paths for those two script members
  (FindJamoDifference and the Extension A comparison) never apply and are
  not part of this port.

  What this port keeps from Vista SP2 that a reader may not expect (each is
  marked where it happens):

    * contractions are looked up not at the character being compared but at
      the start of the candidate plus the characters earlier compressions
      took (Vista keeps a separate cursor for them, 77E59C57 / 77E5A394), so
      a compression is recognised in the first element of a match only;
    * FIND_ENDSWITH counts ignorable characters after the match into both
      the returned position and the returned length (77E3E3ED);
    * a match whose source ends inside an expansion ("s" against U+00DF)
      ends the whole search with -1, without trying later positions.

  NORM_LINGUISTIC_CASING: Vista searches Turkish and Azeri with this flag
  in a variant sort of its own (sort ID 9, GetLocHashNode 77E1AFA3); Windows
  2000 has no such sort, so they are searched with the locale's sort, whose
  case pairs are I/i. An LCID with sort ID 9 is refused, as on Vista.
===========================================================================*/
#include "exnls_private.h"

/* Comparison flags (winnls.h). */
#define FIND_NORM_IGNORECASE             0x00000001UL
#define FIND_NORM_IGNORENONSPACE         0x00000002UL
#define FIND_NORM_IGNORESYMBOLS          0x00000004UL
#define FIND_LINGUISTIC_IGNORECASE       0x00000010UL
#define FIND_LINGUISTIC_IGNOREDIACRITIC  0x00000020UL
#define FIND_NORM_IGNOREKANATYPE         0x00010000UL
#define FIND_NORM_IGNOREWIDTH            0x00020000UL
#define FIND_NORM_LINGUISTIC_CASING      0x08000000UL

/* Search flags. */
#define FIND_STARTSWITH                  0x00100000UL
#define FIND_ENDSWITH                    0x00200000UL
#define FIND_FROMSTART                   0x00400000UL
#define FIND_FROMEND                     0x00800000UL
#define FIND_ANY_DIRECTION               0x00F00000UL

/* Every flag FindNLSStringWorker refuses with ERROR_INVALID_FLAGS
   (77E3FC32): all but the comparison flags above and the four searches --
   SORT_STRINGSORT included. */
#define FIND_REFUSED_FLAGS               0xF70CFFC8UL
/* What is left of the flags once the comparison flags are removed: the
   search (77E3FC96). */
#define FIND_SEARCH_OF(flags)            ((flags) & 0xF7FCFFC8UL)

#define ERROR_INVALID_PARAMETER_CODE     87UL
#define SORT_ID_LINGUISTIC_CASING        9UL     /* Vista's Turkish / Azeri variant */

/* The weight masks of FindFirstIndexOfString's prologue (77E3FE63): what a
   comparison flag makes the weights forget. */
#define WEIGHT_MASK_CASE                 0xE7FFFFFFUL   /* NORM_IGNORECASE: upper / lower case      */
#define WEIGHT_MASK_DIACRITIC            0xFF00FFFFUL   /* NORM_IGNORENONSPACE: the diacritic weight */
#define WEIGHT_MASK_WIDTH                0xFEFFFFFFUL   /* NORM_IGNOREWIDTH: full / half width       */
#define WEIGHT_MASK_KANA                 0xDFFFFFFFUL   /* NORM_IGNOREKANATYPE: hiragana / katakana  */
#define WEIGHT_MASK_RESOLVED             0x3FFFFFFFUL   /* the compression marks, once resolved      */
#define WEIGHT_MASK_DOUBLING             0xE7FFFFFFUL   /* two characters double regardless of case  */

/* LINGUISTIC_IGNORECASE / LINGUISTIC_IGNOREDIACRITIC apply to the scripts up
   to this script member (Latin, Greek, Cyrillic, Armenian, Hebrew, Arabic,
   Devanagari); a weight of 2 is the "no case" / "no diacritic" weight. */
#define LINGUISTIC_LAST_SCRIPT           0x14
#define NEUTRAL_WEIGHT                   2

/* Kana (script member 3): an alphanumeric weight of 0 is a repeat mark (it
   takes the preceding kana), 1 the length mark (it takes that kana's
   vowel), anything else a kana. Vista gives each a weight of the kana
   script (0x22 in the high byte of the Unicode weight) and keeps four extra
   comparison bytes. */
#define KANA_REPEAT_MARK                 0
#define KANA_LENGTH_MARK                 1
#define KANA_UNICODE_WEIGHT_BASE         0x2200
#define KANA_VOWEL_MASK                  0xFF87
#define KANA_NO_WEIGHT                   0x0000FFFFUL   /* a mark with nothing to take        */
#define KANA_TYPE_KANA                   3
#define KANA_TYPE_REPEAT                 4
#define KANA_TYPE_LENGTH                 5

typedef enum _FIND_OUTCOME {
    FIND_NO_MATCH_HERE,      /* try the next starting position           */
    FIND_MATCHED,            /* the value matches from this position      */
    FIND_ABANDONED           /* the search ends with -1 (Vista 77E401AF) */
} FIND_OUTCOME;

/* What one comparison step tells the walk to do next. */
typedef enum _FIND_STEP {
    STEP_ADVANCE_BOTH,       /* the two elements are equal: move past both (77E3FDDE)  */
    STEP_CONTINUE,           /* positions already moved: compare the next (77E3FDFC)   */
    STEP_COMPARE_AGAIN,      /* the value switched to an expansion (77E3FF68)          */
    STEP_MISMATCH            /* this starting position fails (77E4002F)                */
} FIND_STEP;

/* The flags of one search, and the tables it reads. */
typedef struct _FIND_CONTEXT {
    const EXNLS_SORT_TABLES *tables;
    DWORD        flags;                     /* comparison flags                              */
    DWORD        weightMask;                /* WEIGHT_MASK_* the flags call for              */
    BOOL         ignoreNonSpace;            /* NORM_IGNORENONSPACE                           */
    BOOL         ignoreSymbols;             /* NORM_IGNORESYMBOLS                            */
    BOOL         linguisticIgnoreCase;      /* LINGUISTIC_IGNORECASE                         */
    BOOL         linguisticIgnoreDiacritic; /* LINGUISTIC_IGNOREDIACRITIC                    */
    const WCHAR *sourceKanaBound;           /* a source mark looks back no further than this */
} FIND_CONTEXT;

/* One string as the walk reads it (Vista keeps the same fields in its
   frame, for the source and for the value). */
typedef struct _FIND_SIDE {
    const WCHAR *position;          /* the character being compared                         */
    const WCHAR *last;              /* the last character of what is read: the string, or the expansion */
    const WCHAR *contractionCursor; /* where compressions are looked up: the candidate's (or the
                                       value's) first character plus the characters compressions
                                       took beyond their first -- Vista's, see the file header */
    LONG         contractionExtra;  /* characters compressions took beyond their first             */
    const WCHAR *savedPosition;     /* reading an expansion: the expanded character, else NULL      */
    const WCHAR *savedLast;         /* ...and the string's last character                           */
    LONG         expansionRemaining;/* characters of the expansion not yet matched                  */
    WCHAR        expansion[2];      /* the two characters an expansion character sorts as           */
    DWORD        weight;            /* the current element's weight                                 */
    DWORD        kanaExtra;         /* kana: type and case bytes (see ApplyKanaWeights); else 0     */
} FIND_SIDE;

static BOOL IsSymbolScript(BYTE script)
{
    return script >= EXNLS_SCRIPT_FIRST_SYMBOL && script <= EXNLS_SCRIPT_LAST_SYMBOL;
}

static DWORD WeightOf(const EXNLS_SORT_TABLES *tables, WCHAR character)
{
    return tables->weights[character];
}

/*---------------------------------------------------------------------------
  Helpers Vista's search calls.
---------------------------------------------------------------------------*/
/* SkipUnsortable (77E3FB54): the first character from `text` (up to `last`)
   that the search compares -- past unsortable characters (not NUL), combining
   marks under NORM_IGNORENONSPACE and symbols under NORM_IGNORESYMBOLS. A
   result beyond `last` means nothing is left. Raw weights, no flags' mask. */
static const WCHAR *SkipUnsortable(const EXNLS_SORT_TABLES *tables, const WCHAR *text, const WCHAR *last,
                                   BOOL ignoreNonSpace, BOOL ignoreSymbols)
{
    for (; text <= last; text++) {
        BYTE script = EXNLS_WEIGHT_SCRIPT(WeightOf(tables, *text));
        if (script == EXNLS_SCRIPT_UNSORTABLE) {
            if (*text == 0) break;
        } else if (script == EXNLS_SCRIPT_NONSPACE) {
            if (!ignoreNonSpace) break;
        } else if (IsSymbolScript(script)) {
            if (!ignoreSymbols) break;
        } else {
            break;
        }
    }
    return text;
}

/* NlsCountOfWCharsWithinRange (77EA070A), as the search calls it: how many of
   the characters from `text` lie in [lowest, highest], counting at most
   `wanted` (one more when compressions double) and reading at most
   `remaining` -- the characters after the current one, so the last one
   available is counted without being looked at. Only a filter: a lookup it
   allows may still find nothing. */
static int CountCharactersInRange(const WCHAR *text, int remaining, int wanted,
                                  WCHAR lowest, WCHAR highest, BOOL doubling)
{
    int counted = 0;
    if (doubling) wanted++;
    if (wanted <= 0) return 0;
    for (;;) {
        if (remaining == 0 || text[counted] > highest || text[counted] < lowest) return counted + 1;
        counted++;
        remaining--;
        if (counted >= wanted) return counted;
    }
}

/* The compression of `length` (2 or 3) characters at `text`, or NULL. */
static const DWORD *FindCompression(const EXNLS_SORT_TABLES *tables, const WCHAR *text, int length)
{
    DWORD i;
    if (length == 3) {
        for (i = 0; i < tables->threeCharacterCount; i++) {
            const EXNLS_COMPRESSION_3 *entry = &tables->threeCharacterCompressions[i];
            if (entry->characters[0] == text[0] && entry->characters[1] == text[1] &&
                entry->characters[2] == text[2])
                return &entry->weight;
        }
    } else {
        for (i = 0; i < tables->twoCharacterCount; i++) {
            const EXNLS_COMPRESSION_2 *entry = &tables->twoCharacterCompressions[i];
            if (entry->characters[0] == text[0] && entry->characters[1] == text[1])
                return &entry->weight;
        }
    }
    return NULL;
}

/* The compression step for one side (Vista 77E59BE9 for the source,
   77E5A32D for the value): `side->weight` is the raw weight of its
   character. If that character begins compressions, look for the longest one
   at the side's contraction cursor -- three characters, then two -- and take
   its weight; a doubling locale (Hungarian) whose next character has the
   same weight but for case compares from that next character and takes the
   compression's weight without consuming more ("ccs" sorts as "cs" "cs").
   Characters a compression took beyond its first move the side's position
   and cursor on. The compression marks are cleared either way. */
static void ResolveCompression(const EXNLS_SORT_TABLES *tables, FIND_SIDE *side)
{
    int remaining = (int)(side->last - side->position);   /* characters after the current one */
    int remainingBefore = remaining;
    int inRange = 0;                                      /* counted once, reused (Vista caches it) */
    const DWORD *found = NULL;
    BYTE marks = EXNLS_WEIGHT_SCRIPT(side->weight) == EXNLS_SCRIPT_EASTASIA_SPECIAL
                 ? 0 : (BYTE)(EXNLS_WEIGHT_CASE(side->weight) & EXNLS_CASE_COMPRESSION_MARKS);

    if (marks != 0) {
        const WCHAR *cursor = side->contractionCursor;
        int length;
        for (length = 3; length >= 2 && found == NULL; length--) {
            DWORD count = length == 3 ? tables->threeCharacterCount : tables->twoCharacterCount;
            BOOL doubled;
            if (count == 0) continue;
            if (inRange == 0)
                inRange = CountCharactersInRange(cursor, remaining, length, tables->lowestCompressionCharacter,
                                                 tables->highestCompressionCharacter,
                                                 tables->hasDoubleCompressions);
            if (inRange < length) continue;
            doubled = tables->hasDoubleCompressions && inRange >= length + 1 &&
                      ((WeightOf(tables, cursor[1]) ^ WeightOf(tables, cursor[0])) & WEIGHT_MASK_DOUBLING) == 0;
            found = FindCompression(tables, doubled ? cursor + 1 : cursor, length);
            if (found != NULL) {
                side->weight = *found;
                if (!doubled) {
                    side->contractionCursor += length - 1;
                    remaining -= length - 1;
                }
            }
        }
    }
    /* Vista 77E5A32D / 77E5AA61: account for what the compression took. */
    side->contractionExtra += remainingBefore - remaining;
    side->position += remainingBefore - remaining;
    side->weight &= WEIGHT_MASK_RESOLVED;
}

/* Kana (script member 3), as Vista weighs them (77E5AB2B for the source,
   77E5AC4B for the value): a kana gets a weight of the kana script; a repeat
   or length mark takes the weight of the nearest kana before it (looking back
   no further than `lookBackBound`, past ignorable characters, stopping at an
   expansion character), or the weight of the nearest other character, or --
   with nothing to take -- 0xFFFF. Four extra bytes keep what NORM_IGNORECASE
   and friends do not cover: byte 1 tells kana, repeat and length mark apart,
   bytes 0, 2 and 3 are bits of the case weights involved. Returns the script
   member Vista compares with from now on (bits 4..11 of the new Unicode
   weight). */
static BYTE ApplyKanaWeights(const FIND_CONTEXT *context, FIND_SIDE *side, const WCHAR *lookBackBound)
{
    DWORD weight = side->weight;                          /* masked by the flags */
    BYTE alphanumeric = EXNLS_WEIGHT_ALPHANUMERIC(weight);
    BYTE ownCase = (BYTE)(EXNLS_WEIGHT_CASE(weight) & 0x3F);
    WORD unicodeWeight = (WORD)weight;
    DWORD taken = KANA_NO_WEIGHT;                         /* what a mark takes */
    BYTE extraLow = 0, extraType = 0, extraHigh = 0, extraTop = 0;

    if (alphanumeric > KANA_LENGTH_MARK) {
        unicodeWeight = (WORD)(alphanumeric | KANA_UNICODE_WEIGHT_BASE);
        extraLow = (BYTE)(ownCase & 0xC6);
        extraType = KANA_TYPE_KANA;
        extraHigh = (BYTE)(ownCase & 0xE4);
        extraTop = (BYTE)(ownCase & 0xC5);
    } else if (side->savedPosition == NULL) {
        /* (An expansion never yields a kana in Windows 2000's tables; the
           guard keeps the look-back inside the string all the same.) */
        const WCHAR *previous = side->position - 1;
        for (; previous >= lookBackBound; previous--) {
            DWORD candidate = WeightOf(context->tables, *previous) & context->weightMask;
            BYTE script = EXNLS_WEIGHT_SCRIPT(candidate);
            if (script < EXNLS_SCRIPT_EASTASIA_SPECIAL) {
                taken = KANA_NO_WEIGHT;
                if (script == EXNLS_SCRIPT_EXPANSION) break;
            } else if (script == EXNLS_SCRIPT_EASTASIA_SPECIAL) {
                if (EXNLS_WEIGHT_ALPHANUMERIC(candidate) > KANA_LENGTH_MARK) {
                    BYTE baseCase = (BYTE)(EXNLS_WEIGHT_CASE(candidate) & 0x3F);
                    WORD baseUnicodeWeight = (WORD)(EXNLS_WEIGHT_ALPHANUMERIC(candidate) | KANA_UNICODE_WEIGHT_BASE);
                    taken = (candidate & 0xFFFF0000UL) | baseUnicodeWeight;
                    extraLow = (BYTE)(baseCase & 0xC6);
                    extraHigh = (BYTE)(baseCase & 0xE4);
                    if (alphanumeric == KANA_REPEAT_MARK) {
                        unicodeWeight = baseUnicodeWeight;
                        extraType = KANA_TYPE_REPEAT;
                        extraTop = (BYTE)(baseCase & 0xC5);
                    } else {
                        unicodeWeight = (WORD)(baseUnicodeWeight & KANA_VOWEL_MASK);
                        extraType = KANA_TYPE_LENGTH;
                        extraTop = (BYTE)(ownCase & 0xC5);
                    }
                    break;
                }
                taken = KANA_NO_WEIGHT;
            } else {
                taken = candidate;
                unicodeWeight = (WORD)candidate;
                break;
            }
        }
    }

    if (alphanumeric > KANA_LENGTH_MARK || taken != KANA_NO_WEIGHT) {
        /* The new Unicode weight, case weight 2, the diacritic weight kept. */
        side->weight = (weight & 0x00FF0000UL) | ((DWORD)NEUTRAL_WEIGHT << 24) | unicodeWeight;
        side->kanaExtra = (DWORD)extraLow | ((DWORD)extraType << 8) | ((DWORD)extraHigh << 16) |
                          ((DWORD)extraTop << 24);
    } else {
        side->weight = KANA_NO_WEIGHT;
        side->kanaExtra = 0;
        unicodeWeight = (WORD)KANA_NO_WEIGHT;
    }
    return (BYTE)(unicodeWeight >> 4);
}

/* Switch a side to the two characters its expansion character sorts as
   (Vista 77E5AE1D for the source, 77E5AF85 for the value). FALSE when the
   table has no such entry (a damaged table: the character then matches
   nothing). */
static BOOL EnterExpansion(const EXNLS_SORT_TABLES *tables, FIND_SIDE *side)
{
    DWORD entry = EXNLS_WEIGHT_ALPHANUMERIC(side->weight);   /* Windows 2000 keeps the entry here */
    if (entry >= tables->expansionCount) return FALSE;
    if (side->savedPosition == NULL) {
        side->savedPosition = side->position;
        side->savedLast = side->last;
    }
    side->expansion[0] = tables->expansions[entry].first;
    side->expansion[1] = tables->expansions[entry].second;
    side->position = &side->expansion[0];
    side->last = &side->expansion[1];
    side->expansionRemaining = 2;
    return TRUE;
}

/* Moving past a matched element (Vista 77E3FDDE): a side reading an
   expansion returns to its string after the expansion's last character. */
static void AdvanceSide(FIND_SIDE *side)
{
    if (side->savedPosition != NULL && --side->expansionRemaining == 0) {
        side->position = side->savedPosition;
        side->last = side->savedLast;
        side->savedPosition = NULL;
    }
    side->position++;
}

/* The case weight a comparison uses (Vista 77E3FD6F). */
static BYTE CaseOf(const FIND_CONTEXT *context, DWORD weight)
{
    if (context->linguisticIgnoreCase && EXNLS_WEIGHT_SCRIPT(weight) <= LINGUISTIC_LAST_SCRIPT)
        return NEUTRAL_WEIGHT;
    return (BYTE)(EXNLS_WEIGHT_CASE(weight) & 0x3F);
}

/* The diacritic weight a comparison uses (Vista 77E3FDA1). */
static WORD DiacriticOf(const FIND_CONTEXT *context, DWORD weight)
{
    if (context->linguisticIgnoreDiacritic && EXNLS_WEIGHT_SCRIPT(weight) <= LINGUISTIC_LAST_SCRIPT)
        return NEUTRAL_WEIGHT;
    return EXNLS_WEIGHT_DIACRITIC(weight);
}

/* Two letters (or kana) of one script with the same alphanumeric weight:
   case, then the kana bytes, then the diacritics -- the latter with the
   combining marks that follow each character added in (Vista 77E3FD6F ..
   77E5ADFB). */
static FIND_STEP CompareLetters(const FIND_CONTEXT *context, FIND_SIDE *source, FIND_SIDE *value)
{
    const EXNLS_SORT_TABLES *tables = context->tables;
    WORD sourceDiacritic, valueDiacritic;

    if (EXNLS_WEIGHT_ALPHANUMERIC(source->weight) != EXNLS_WEIGHT_ALPHANUMERIC(value->weight))
        return STEP_MISMATCH;
    if (CaseOf(context, source->weight) != CaseOf(context, value->weight)) return STEP_MISMATCH;
    if (source->kanaExtra != value->kanaExtra) {
        /* Only NORM_IGNORENONSPACE lets kana differ, and then only in the
           low two bytes. */
        if (!context->ignoreNonSpace) return STEP_MISMATCH;
        if ((BYTE)(source->kanaExtra >> 16) != (BYTE)(value->kanaExtra >> 16)) return STEP_MISMATCH;
        if ((BYTE)(source->kanaExtra >> 24) != (BYTE)(value->kanaExtra >> 24)) return STEP_MISMATCH;
    }
    sourceDiacritic = DiacriticOf(context, source->weight);
    valueDiacritic = DiacriticOf(context, value->weight);
    if (sourceDiacritic == valueDiacritic) return STEP_ADVANCE_BOTH;

    /* Different diacritics: add the marks that follow (raw weights), each
       side moving onto its last mark. */
    while (source->position < source->last) {
        DWORD next = WeightOf(tables, source->position[1]);
        if (EXNLS_WEIGHT_SCRIPT(next) != EXNLS_SCRIPT_NONSPACE) break;
        sourceDiacritic = (WORD)(sourceDiacritic + EXNLS_WEIGHT_DIACRITIC(next));
        source->position++;
    }
    while (value->position < value->last) {
        DWORD next = WeightOf(tables, value->position[1]);
        if (EXNLS_WEIGHT_SCRIPT(next) != EXNLS_SCRIPT_NONSPACE) break;
        valueDiacritic = (WORD)(valueDiacritic + EXNLS_WEIGHT_DIACRITIC(next));
        value->position++;
    }
    return sourceDiacritic == valueDiacritic ? STEP_ADVANCE_BOTH : STEP_MISMATCH;
}

/* Two runs of combining marks where both sides have one (and
   NORM_IGNORENONSPACE is off): their diacritic weights must add up the same
   (Vista 77E5AE9F). Both sides move past their runs. */
static FIND_STEP CompareNonSpaceRuns(const FIND_CONTEXT *context, FIND_SIDE *source, FIND_SIDE *value)
{
    const EXNLS_SORT_TABLES *tables = context->tables;
    WORD sourceSum = DiacriticOf(context, source->weight);
    WORD valueSum = DiacriticOf(context, value->weight);

    for (source->position++; source->position <= source->last; source->position++) {
        DWORD next = WeightOf(tables, *source->position);
        if (EXNLS_WEIGHT_SCRIPT(next) != EXNLS_SCRIPT_NONSPACE) break;
        sourceSum = (WORD)(sourceSum + EXNLS_WEIGHT_DIACRITIC(next));
    }
    for (value->position++; value->position <= value->last; value->position++) {
        DWORD next = WeightOf(tables, *value->position);
        if (EXNLS_WEIGHT_SCRIPT(next) != EXNLS_SCRIPT_NONSPACE) break;
        valueSum = (WORD)(valueSum + EXNLS_WEIGHT_DIACRITIC(next));
    }
    return sourceSum == valueSum ? STEP_CONTINUE : STEP_MISMATCH;
}

/*---------------------------------------------------------------------------
  One comparison step: the elements at the two positions (Vista
  77E3FF68 .. 77E401C9, shared by FindFirstIndexOfString and
  FindLastIndexOfString).
---------------------------------------------------------------------------*/
static FIND_STEP CompareElements(const FIND_CONTEXT *context, FIND_SIDE *source, FIND_SIDE *value)
{
    const EXNLS_SORT_TABLES *tables = context->tables;
    BYTE sourceScript, valueScript;
    BOOL advanced = FALSE;          /* the source passed over a character it may ignore */

    if (tables->hasCompressions) {
        source->weight = WeightOf(tables, *source->position);
        value->weight = WeightOf(tables, *value->position);
        ResolveCompression(tables, source);
        ResolveCompression(tables, value);
        if (source->weight == value->weight) return STEP_ADVANCE_BOTH;
    } else {
        if (*source->position == *value->position) return STEP_ADVANCE_BOTH;
        source->weight = WeightOf(tables, *source->position);
        value->weight = WeightOf(tables, *value->position);
    }

    sourceScript = EXNLS_WEIGHT_SCRIPT(source->weight);
    valueScript = EXNLS_WEIGHT_SCRIPT(value->weight);
    source->weight &= context->weightMask;
    value->weight &= context->weightMask;
    source->kanaExtra = 0;
    value->kanaExtra = 0;
    if (sourceScript == EXNLS_SCRIPT_EASTASIA_SPECIAL)
        sourceScript = ApplyKanaWeights(context, source, context->sourceKanaBound);
    if (valueScript == EXNLS_SCRIPT_EASTASIA_SPECIAL)
        valueScript = ApplyKanaWeights(context, value, value->contractionCursor);

    if (sourceScript == valueScript && sourceScript >= EXNLS_SCRIPT_FIRST_LETTER)
        return CompareLetters(context, source, value);

    /* 77E40120: equal weights of different characters (or classes). */
    if (source->weight == value->weight)
        return (*value->position != 0 || *source->position == 0) ? STEP_ADVANCE_BOTH : STEP_MISMATCH;

    /* The source's character. */
    if (sourceScript == EXNLS_SCRIPT_UNSORTABLE) {
        if (*source->position == 0) return STEP_MISMATCH;
        source->position++;
        advanced = TRUE;
    } else if (sourceScript == EXNLS_SCRIPT_NONSPACE) {
        if (context->ignoreNonSpace) {
            source->position++;
            advanced = TRUE;
        } else if (valueScript == EXNLS_SCRIPT_NONSPACE) {
            return CompareNonSpaceRuns(context, source, value);
        }
    } else if (sourceScript == EXNLS_SCRIPT_EXPANSION) {
        /* Two different expansion characters can only match ignoring case. */
        if (valueScript == EXNLS_SCRIPT_EXPANSION && !(context->flags & FIND_NORM_IGNORECASE))
            return STEP_MISMATCH;
        if (!EnterExpansion(tables, source)) return STEP_MISMATCH;
        advanced = TRUE;
    } else if (IsSymbolScript(sourceScript) && context->ignoreSymbols) {
        source->position++;
        advanced = TRUE;
    }

    /* The value's character (77E40150). */
    if (valueScript == EXNLS_SCRIPT_UNSORTABLE) {
        if (*value->position == 0) return STEP_MISMATCH;
        value->position++;
        return STEP_CONTINUE;
    }
    if (valueScript == EXNLS_SCRIPT_NONSPACE && context->ignoreNonSpace) {
        value->position++;
        return STEP_CONTINUE;
    }
    if (valueScript == EXNLS_SCRIPT_EXPANSION)
        return EnterExpansion(tables, value) ? STEP_COMPARE_AGAIN : STEP_MISMATCH;
    if (IsSymbolScript(valueScript) && context->ignoreSymbols) {
        value->position++;
        return STEP_CONTINUE;
    }
    return advanced ? STEP_CONTINUE : STEP_MISMATCH;
}

/* Walk the value against the source from the sides' starting positions. */
static FIND_OUTCOME MatchFrom(const FIND_CONTEXT *context, FIND_SIDE *source, FIND_SIDE *value)
{
    const EXNLS_SORT_TABLES *tables = context->tables;

    if (value->position <= value->last) {
        for (;;) {
            FIND_STEP step;
            if (source->position > source->last) goto SourceUsedUp;      /* 77E3FE24 */
            step = CompareElements(context, source, value);
            if (step == STEP_MISMATCH) return FIND_NO_MATCH_HERE;
            if (step == STEP_COMPARE_AGAIN) continue;
            if (step == STEP_ADVANCE_BOTH) {
                AdvanceSide(source);
                AdvanceSide(value);
            }
            if (value->position > value->last) break;                    /* 77E3FDFC */
        }
    }
    /* The value is used up (77E3FE08): a combining mark right after the match
       would change the source's last character, unless marks are ignored. */
    if (source->position <= source->last && !context->ignoreNonSpace &&
        EXNLS_WEIGHT_SCRIPT(WeightOf(tables, *source->position)) == EXNLS_SCRIPT_NONSPACE)
        return FIND_NO_MATCH_HERE;

SourceUsedUp:
    /* What is left of the value must be ignorable (77E3FE27). */
    for (; value->position <= value->last; value->position++) {
        BYTE script = EXNLS_WEIGHT_SCRIPT(WeightOf(tables, *value->position));
        if (script == EXNLS_SCRIPT_UNSORTABLE) {
            if (*value->position == 0) return FIND_NO_MATCH_HERE;
        } else if (script == EXNLS_SCRIPT_NONSPACE) {
            if (!context->ignoreNonSpace) return FIND_NO_MATCH_HERE;
        } else if (IsSymbolScript(script)) {
            if (!context->ignoreSymbols) return FIND_NO_MATCH_HERE;
        } else {
            return FIND_NO_MATCH_HERE;
        }
    }
    /* The value ended in the middle of the source's expansion: Vista gives up
       the whole search (77E3FD23). */
    if (source->position == &source->expansion[0] || source->position == &source->expansion[1])
        return FIND_ABANDONED;
    return FIND_MATCHED;
}

static void InitContext(FIND_CONTEXT *context, const EXNLS_SORT_TABLES *tables, DWORD flags,
                        const WCHAR *sourceKanaBound)
{
    context->tables = tables;
    context->flags = flags;
    context->weightMask = 0xFFFFFFFFUL;
    if (flags & FIND_NORM_IGNORECASE) context->weightMask = WEIGHT_MASK_CASE;
    if (flags & FIND_NORM_IGNORENONSPACE) context->weightMask &= WEIGHT_MASK_DIACRITIC;
    if (flags & FIND_NORM_IGNOREWIDTH) context->weightMask &= WEIGHT_MASK_WIDTH;
    if (flags & FIND_NORM_IGNOREKANATYPE) context->weightMask &= WEIGHT_MASK_KANA;
    context->ignoreNonSpace = (flags & FIND_NORM_IGNORENONSPACE) != 0;
    context->ignoreSymbols = (flags & FIND_NORM_IGNORESYMBOLS) != 0;
    context->linguisticIgnoreCase = (flags & FIND_LINGUISTIC_IGNORECASE) != 0;
    context->linguisticIgnoreDiacritic = (flags & FIND_LINGUISTIC_IGNOREDIACRITIC) != 0;
    context->sourceKanaBound = sourceKanaBound;
}

static void InitSide(FIND_SIDE *side, const WCHAR *first, const WCHAR *last)
{
    side->position = first;
    side->last = last;
    side->contractionCursor = first;
    side->contractionExtra = 0;
    side->savedPosition = NULL;
    side->savedLast = NULL;
    side->expansionRemaining = 0;
    side->weight = 0;
    side->kanaExtra = 0;
}

/*---------------------------------------------------------------------------
  The four searches.
---------------------------------------------------------------------------*/
/* FindFirstIndexOfString (77E3FE63): the first starting position from
   `startIndex` to `lastIndex` of the source where the value matches. The
   index (from `source`) or -1; *found the source characters matched. */
static int FindFirstIndexOfString(const EXNLS_SORT_TABLES *tables, const WCHAR *source, const WCHAR *value,
                                  int startIndex, int lastIndex, int valueCount, DWORD flags, int *found)
{
    FIND_CONTEXT context;
    FIND_SIDE sourceSide, valueSide;
    const WCHAR *sourceLimit = source + lastIndex;
    const WCHAR *valueLast = value + valueCount - 1;
    const WCHAR *valueFirst, *candidate;

    InitContext(&context, tables, flags, source + startIndex);
    valueFirst = SkipUnsortable(tables, value, valueLast, context.ignoreNonSpace, context.ignoreSymbols);
    if (valueFirst > valueLast) {             /* nothing in the value to find */
        *found = 0;
        return startIndex;
    }
    for (candidate = source + startIndex; candidate <= sourceLimit; ) {
        const WCHAR *start = SkipUnsortable(tables, candidate, sourceLimit, context.ignoreNonSpace,
                                            context.ignoreSymbols);
        FIND_OUTCOME outcome;
        if (start > sourceLimit) break;
        InitSide(&sourceSide, start, sourceLimit);
        InitSide(&valueSide, valueFirst, valueLast);
        outcome = MatchFrom(&context, &sourceSide, &valueSide);
        if (outcome == FIND_MATCHED) {
            *found = (int)(sourceSide.position - start);
            return (int)(start - source);
        }
        if (outcome == FIND_ABANDONED) {
            *found = 0;
            return -1;
        }
        candidate = start + 1;
    }
    SetLastError(0);
    return -1;
}

/* FindLastIndexOfString (77E3E0D7): the last starting position, from
   `startIndex` down to `endIndex`, where the value matches -- each match
   still walked forward. Unlike the first search, a starting position is not
   moved past ignorable characters, and a repeat or length mark of the source
   may look back to the source's first character. */
static int FindLastIndexOfString(const EXNLS_SORT_TABLES *tables, const WCHAR *source, const WCHAR *value,
                                 int startIndex, int endIndex, int valueCount, DWORD flags, int *found)
{
    FIND_CONTEXT context;
    FIND_SIDE sourceSide, valueSide;
    const WCHAR *lowestCandidate = source + endIndex;
    const WCHAR *sourceLimit = source + startIndex;
    const WCHAR *valueLast = value + valueCount - 1;
    const WCHAR *valueFirst, *candidate;

    InitContext(&context, tables, flags, source);
    valueFirst = SkipUnsortable(tables, value, valueLast, context.ignoreNonSpace, context.ignoreSymbols);
    if (valueFirst > valueLast) {
        *found = 0;
        return startIndex;
    }
    for (candidate = sourceLimit; candidate >= lowestCandidate; candidate--) {
        FIND_OUTCOME outcome;
        InitSide(&sourceSide, candidate, sourceLimit);
        InitSide(&valueSide, valueFirst, valueLast);
        outcome = MatchFrom(&context, &sourceSide, &valueSide);
        if (outcome == FIND_MATCHED) {
            *found = (int)(sourceSide.position - candidate);
            return (int)(candidate - lowestCandidate);
        }
        if (outcome == FIND_ABANDONED) {
            *found = 0;
            return -1;
        }
    }
    SetLastError(0);
    return -1;
}

/* FindIfIsPrefix (77E400A0): past the ignorable characters the source
   begins with, the value must match at the very start. 0 (with *found the
   characters matched, ignorable ones included) or not 0. */
static int FindIfIsPrefix(const EXNLS_SORT_TABLES *tables, const WCHAR *source, int sourceCount,
                          const WCHAR *value, int valueCount, DWORD flags, int *found)
{
    const WCHAR *start = source, *end = source + sourceCount;
    BOOL ignoreNonSpace = (flags & FIND_NORM_IGNORENONSPACE) != 0;
    BOOL ignoreSymbols = (flags & FIND_NORM_IGNORESYMBOLS) != 0;
    int matched = 0, result;

    for (; start < end; start++, sourceCount--) {
        BYTE script = EXNLS_WEIGHT_SCRIPT(WeightOf(tables, *start));
        if (script == EXNLS_SCRIPT_UNSORTABLE) {
            if (*start == 0) break;
        } else if (script == EXNLS_SCRIPT_NONSPACE) {
            if (!ignoreNonSpace) break;
        } else if (IsSymbolScript(script)) {
            if (!ignoreSymbols) break;
        } else {
            break;
        }
    }
    result = FindFirstIndexOfString(tables, start, value, 0, sourceCount - 1, valueCount, flags, &matched);
    if (result == 0) *found = (int)(start - source) + matched;
    return result;
}

/* FindIfIsSuffix (77E3E38C): the last match, which may be followed by
   ignorable characters only. As on Vista, those characters are counted into
   the returned position as well as into *found (77E3E3ED). */
static int FindIfIsSuffix(const EXNLS_SORT_TABLES *tables, const WCHAR *source, int sourceCount,
                          const WCHAR *value, int valueCount, DWORD flags, int *found)
{
    BOOL ignoreNonSpace = (flags & FIND_NORM_IGNORENONSPACE) != 0;
    BOOL ignoreSymbols = (flags & FIND_NORM_IGNORESYMBOLS) != 0;
    int matched = 0, trailing;
    int result = FindLastIndexOfString(tables, source, value, sourceCount - 1, 0, valueCount, flags, &matched);
    const WCHAR *matchEnd, *end, *next;

    if (result < 0) return -1;
    if (matched == sourceCount || (matched == 0 && result == sourceCount - 1)) {
        *found = matched;
        return result;
    }
    matchEnd = source + result + matched;
    end = source + sourceCount;
    for (next = matchEnd; next < end; next++) {
        BYTE script = EXNLS_WEIGHT_SCRIPT(WeightOf(tables, *next));
        if (script == EXNLS_SCRIPT_UNSORTABLE) {
            if (*next == 0) return -1;
        } else if (script == EXNLS_SCRIPT_NONSPACE) {
            if (!ignoreNonSpace) return -1;
        } else if (!IsSymbolScript(script) || !ignoreSymbols) {
            return -1;
        }
    }
    trailing = next > matchEnd ? (int)(next - matchEnd) : 0;
    *found = matched + trailing;
    return result + trailing;
}

/*---------------------------------------------------------------------------
  FindNLSStringWorker (77E3FC15): the flags, the lengths, the search.
---------------------------------------------------------------------------*/
static int FindWorker(const EXNLS_SORT_TABLES *tables, DWORD flags, LPCWSTR source, int sourceCount,
                      LPCWSTR value, int valueCount, int *foundCount)
{
    int found = 0, result;
    DWORD search;

    if ((flags & FIND_ANY_DIRECTION) == 0) flags |= FIND_FROMSTART;
    if ((flags & FIND_REFUSED_FLAGS) != 0 ||
        /* more than one search */
        ((((flags & 0xFFF00000UL) - 1) & flags) & FIND_ANY_DIRECTION) != 0 ||
        /* NORM_IGNORENONSPACE with LINGUISTIC_IGNOREDIACRITIC */
        ((((flags & 0xFFFFFFE2UL) - 1) & flags) & 0x22UL) != 0 ||
        /* NORM_IGNORECASE with LINGUISTIC_IGNORECASE */
        ((((flags & 0xFFFFFFF1UL) - 1) & flags) & 0x11UL) != 0) {
        SetLastError(EXNLS_ERROR_INVALID_FLAGS);
        return -1;
    }
    if (sourceCount == -1) sourceCount = ExNlsWideLength(source);
    if (valueCount == -1) valueCount = ExNlsWideLength(value);
    if (sourceCount == 0 && valueCount == 0) {
        SetLastError(0);
        if (foundCount != NULL) *foundCount = 0;
        return 0;
    }

    search = FIND_SEARCH_OF(flags);
    if (search == FIND_STARTSWITH) {
        result = FindIfIsPrefix(tables, source, sourceCount, value, valueCount, flags & ~FIND_STARTSWITH, &found);
        if (result != 0) result = -1;
    } else if (search == FIND_ENDSWITH) {
        if (valueCount == 0) {
            found = 0;
            result = sourceCount;
        } else {
            result = FindIfIsSuffix(tables, source, sourceCount, value, valueCount, flags & ~FIND_ENDSWITH, &found);
        }
    } else if (search == FIND_FROMSTART) {
        result = FindFirstIndexOfString(tables, source, value, 0, sourceCount - 1, valueCount,
                                        flags & ~FIND_FROMSTART, &found);
    } else if (search == FIND_FROMEND) {
        result = FindLastIndexOfString(tables, source, value, sourceCount - 1, 0, valueCount,
                                       flags & ~FIND_FROMEND, &found);
    } else {
        SetLastError(ERROR_INVALID_PARAMETER_CODE);
        return -1;
    }
    if (result != -1 && foundCount != NULL) *foundCount = found;
    return result;
}

/* The tables a FindNLSString call searches with, or NULL (the caller then
   reports ERROR_INVALID_PARAMETER, as Vista's NlsValidateLocale failing
   does). `resolvedLocale` is 0 for a locale Windows 2000 does not serve. */
static const EXNLS_SORT_TABLES *SearchTables(LCID resolvedLocale)
{
    if (resolvedLocale == 0) return NULL;
    if (((resolvedLocale >> 16) & 0xF) == SORT_ID_LINGUISTIC_CASING) return NULL;
    return ExNlsSortTables(resolvedLocale);
}

int WINAPI ExNlsFindNLSString(LCID locale, DWORD flags, LPCWSTR source, int sourceCount,
                              LPCWSTR value, int valueCount, int *foundCount)
{
    const EXNLS_SORT_TABLES *tables = SearchTables(ExNlsResolveLocale(locale));
    if (tables == NULL || sourceCount < -1 || source == NULL || valueCount < -1 || value == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER_CODE);
        return -1;
    }
    return FindWorker(tables, flags, source, sourceCount, value, valueCount, foundCount);
}

/* Vista SP2 passes lpVersionInformation, lpReserved and sortHandle on to
   the worker, which reads none of them. */
int WINAPI ExNlsFindNLSStringEx(LPCWSTR localeName, DWORD flags, LPCWSTR source, int sourceCount,
                                LPCWSTR value, int valueCount, int *foundCount, void *versionInformation,
                                LPVOID reserved, LPARAM sortHandle)
{
    const EXNLS_SORT_TABLES *tables = SearchTables(ExNlsLocaleFromName(localeName));
    (void)versionInformation;
    (void)reserved;
    (void)sortHandle;
    if (tables == NULL || sourceCount < -1 || source == NULL || valueCount < -1 || value == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER_CODE);
        return -1;
    }
    return FindWorker(tables, flags, source, sourceCount, value, valueCount, foundCount);
}
