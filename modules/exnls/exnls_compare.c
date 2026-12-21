/*===========================================================================
  exnls_compare.c -- Windows Vista's string comparison with
                     LINGUISTIC_IGNORECASE and LINGUISTIC_IGNOREDIACRITIC,
                     over Windows 2000's sorting weights.

  CompareStringEx compares two strings the way the locale sorts them.
  Windows Vista added two flags that change the weights a comparison looks
  at (exnls_linguistic.c checks them); every other comparison is Windows
  2000's own CompareStringW. This module is the port of Windows Vista SP2's
  LongCompareStringW (kernel32 6.0.6002.18005, 77E378AF, read with
  Microsoft's symbols), which CompareStringWorker (77E39C52) calls, reading
  Windows 2000's tables -- the weights, compressions, expansions, French and
  Korean rules Windows 2000's CompareStringW sorts with in this process
  (exnls_sorttables.c).

  HOW IT COMPARES
  ---------------
  The two strings are walked side by side, one sorting element at a time.
  An element is a character's weight (masked by the flags), or the weight of
  the compression it begins, or one character of what an expansion character
  sorts as. Equal elements move both sides on. Otherwise:

    * the first difference of Unicode weight (script member and alphanumeric
      weight) decides at once;
    * a difference that is only of diacritics -- after adding the combining
      marks that follow each element -- or only of case is remembered (the
      first one; for French the last diacritic one) and decides if nothing
      else does;
    * unsortable characters are passed over, combining marks under
      NORM_IGNORENONSPACE and symbols under NORM_IGNORESYMBOLS too; a
      combining mark facing anything else is a diacritic difference;
    * punctuation, unless SORT_STRINGSORT, does not take part: the first
      punctuation difference is remembered and decides after case;
    * kana and the repeat and length marks get the kana script's weight and
      four extra weights (kana type, small/large, ...), compared after case
      and diacritics.

  When one string ends, the other is greater if anything sortable is left in
  it; otherwise the remembered differences decide, in Vista's order:
  diacritics, case, the extra weights, punctuation. Equal strings give
  CSTR_EQUAL (2).

  THE TWO FLAGS
  -------------
  LINGUISTIC_IGNORECASE compares every element whose script member is at
  most 0x14 (Latin, Greek, Cyrillic, Armenian, Hebrew, Arabic, Devanagari
  ...) with case weight 2, "no case" -- punctuation's case included;
  LINGUISTIC_IGNOREDIACRITIC does the same for diacritic weights, and a
  combining mark then adds 2 to the element before it instead of its own
  weight.

  WHAT DIFFERS FROM VISTA'S DATA, AND HOW THIS PORT FOLLOWS IT
  ------------------------------------------------------------
  * Windows 2000 keeps an expansion character's entry number in its
    alphanumeric weight (Vista's tables, in the diacritic weight).
  * Windows 2000's compressions are of two and three characters; Vista's
    engine tries its longer ones first (none in these tables), then three,
    then two. Windows 2000's compression tables are in no order and are
    searched from the start (Vista halves sorted tables: the same entry is
    found).
  * No character of Windows 2000's tables has the script members Vista uses
    for old Hangul jamo (4) and CJK Extension A (5): Vista's handling of
    them (FindJamoDifference and the Extension A weights) is not part of
    this port, and such a character would compare as a letter.
  * Korean: Windows 2000's script order for every Korean locale (LANGID
    0x0412; Vista: its node flag 0x4000), the order InitKoreanWeights builds.
  * An expansion's two characters are held in a small buffer, and Vista's
    engine does not stop at its end: its stack holds the second side's
    buffer right before the first side's, followed by the two sides'
    expansion counters, and a side that reads past its own buffer reads
    those. That happens when an expansion's characters begin a compression
    of the locale -- with Windows 2000's tables, Vietnamese, where U+00FE
    "thorn" expands to "th" and "th" is a letter of its own: the
    compression uses up the buffer and Vista then compares what it finds
    after it (the first side, the other side's expansion counter; the second
    side, the first side's "th" once more) instead of the rest of the
    string. So Vista finds thorn-"a" (U+00FE U+0061) less than itself,
    which no sort can work with (.NET's Array.Sort reports the comparer as
    inconsistent). This port sorts the expansion as Vista means it to: the
    compression uses up the expansion's characters, and the comparison goes
    on with the rest of the string (thorn-"a" equals "tha" in Vietnamese
    under LINGUISTIC_IGNORECASE). A compression is looked up only among the
    buffer's characters (a terminating 0 follows them), and the scan of
    what is left of a string goes from the buffer back to the string.

  Results are Vista's: CSTR_LESS_THAN (1), CSTR_EQUAL (2), CSTR_GREATER_THAN
  (3); 0 with the error Windows 2000 gives for a locale it cannot sort in.
===========================================================================*/
#include "exnls_private.h"

/* Flags (winnls.h), and the internal flag Vista reads as "both strings end
   at their NUL" (LongCompareStringW 77E3790C). */
#define CMP_NORM_IGNORECASE              0x00000001UL
#define CMP_NORM_IGNORENONSPACE          0x00000002UL
#define CMP_NORM_IGNORESYMBOLS           0x00000004UL
#define CMP_LINGUISTIC_IGNORECASE        0x00000010UL
#define CMP_LINGUISTIC_IGNOREDIACRITIC   0x00000020UL
#define CMP_SORT_STRINGSORT              0x00001000UL
#define CMP_NORM_IGNOREKANATYPE          0x00010000UL
#define CMP_NORM_IGNOREWIDTH             0x00020000UL
#define CMP_STOP_AT_NUL                  0x10000000UL

#define ERROR_INVALID_PARAMETER_CODE     87UL

#define CSTR_LESS_THAN                   1
#define CSTR_EQUAL                       2
#define CSTR_GREATER_THAN                3

/* A count Vista gives a NUL-terminated string. */
#define NUL_TERMINATED                   (-2)

/* An element not read yet (Vista's CMP_INVALID_WEIGHT). */
#define INVALID_WEIGHT                   0xFFFFFFFFUL

/* What the flags make the weights forget (77E379CB .. 77E37A37). */
#define MASK_NONE                        0xFFFFFFFFUL
#define MASK_CASE                        0xE7FFFFFFUL
#define MASK_DIACRITIC                   0xFF00FFFFUL
#define MASK_CASE_DIACRITIC              0xE700FFFFUL
#define MASK_KANA                        0xDFFFFFFFUL
#define MASK_WIDTH                       0xFEFFFFFFUL
#define MASK_KANA_WIDTH                  0xDEFFFFFFUL
#define MASK_RESOLVED                    0x3FFFFFFFUL   /* the compression marks, once looked at */
#define MASK_DOUBLING                    0xE7FFFFFFUL   /* equal but for case, for doubling     */

/* Which remembered differences are still being looked for (Vista's state). */
#define STATE_DIACRITIC                  0x1    /* the first diacritic difference      */
#define STATE_REVERSE_DIACRITIC          0x2    /* French: the last one                */
#define STATE_CASE                       0x4
#define STATE_ALWAYS                     0x8

/* Script members. */
#define SM_UNSORTABLE                    0
#define SM_NONSPACE_MARK                 1
#define SM_EXPANSION                     2
#define SM_EASTASIA_SPECIAL              3
#define SM_JAMO_SPECIAL                  4
#define SM_EXTENSION_A                   5
#define SM_PUNCTUATION                   6
#define SM_FIRST_SYMBOL                  7
#define SM_LAST_SYMBOL                   12
#define SM_LAST_LINGUISTIC               0x14

#define NEUTRAL_WEIGHT                   2
#define KANA_SCRIPT_MEMBER               0x22
#define KANA_LENGTH_MARK                 1
#define KANA_VOWEL_MASK                  0xFF87
#define NO_KANA_WEIGHT                   0xFFFFUL
#define COMPRESSION_MARKS                0xC0

/*---------------------------------------------------------------------------
  One side of the comparison.
---------------------------------------------------------------------------*/
typedef struct _COMPARE_SIDE {
    const WCHAR *start;            /* the string's first character                         */
    const WCHAR *position;         /* the character being compared                          */
    int          remaining;        /* characters left, this one included (NUL-terminated:
                                      counts down from -2 and never reaches 0)              */
    int          count;            /* the string's count, or NUL_TERMINATED                 */
    DWORD        weight;           /* the element's masked weight, or INVALID_WEIGHT        */
    WORD         unicodeWeight;    /* its script member and alphanumeric weight             */
    BYTE         extra[4];         /* kana: its four extra weights                          */
    const WCHAR *expandedFrom;     /* reading an expansion: the expansion character         */
    int          expansionLeft;    /* ... and how many of its characters are left           */
    WCHAR        expansion[3];     /* the two characters it sorts as, and a terminating 0   */
} COMPARE_SIDE;

/* The flags of one comparison, and what it remembers. */
typedef struct _COMPARE_CONTEXT {
    const EXNLS_SORT_TABLES *tables;
    DWORD mask;
    DWORD state;
    BOOL  ignoreNonSpace;
    BOOL  ignoreSymbols;
    BOOL  stringSort;
    BOOL  linguisticCase;
    BOOL  linguisticDiacritic;
    BOOL  korean;
    BOOL  punctuationSettled;      /* punctuation no longer looked at (Vista's [ebp-0x54])   */
    int   diacriticResult;         /* the remembered differences: 0, 1 or 3                  */
    int   caseResult;
    int   punctuationResult;       /* Vista keeps two punctuation results                    */
    int   punctuationLaterResult;
    BYTE  extraResult[4];
} COMPARE_CONTEXT;

static DWORD RawWeight(const COMPARE_CONTEXT *context, WCHAR character)
{
    return context->tables->weights[character];
}

static BOOL AtEnd(const COMPARE_SIDE *side)
{
    return side->remaining == 0 || (*side->position == 0 && side->count == NUL_TERMINATED);
}

/* The section-1 weight Vista compares: script member and alphanumeric
   weight, the script member replaced by its Korean place for Korean. */
static WORD UnicodeWeightOf(const COMPARE_CONTEXT *context, DWORD weight)
{
    if (!context->korean) return (WORD)weight;
    return (WORD)(((WORD)context->tables->koreanScriptWeights[EXNLS_WEIGHT_SCRIPT(weight)] << 8) |
                  EXNLS_WEIGHT_ALPHANUMERIC(weight));
}

static WORD KanaUnicodeWeight(const COMPARE_CONTEXT *context, BYTE alphanumeric)
{
    BYTE script = context->korean ? context->tables->koreanScriptWeights[KANA_SCRIPT_MEMBER] : KANA_SCRIPT_MEMBER;
    return (WORD)(((WORD)script << 8) | alphanumeric);
}

static void FetchWeight(const COMPARE_CONTEXT *context, COMPARE_SIDE *side)
{
    if (side->weight == INVALID_WEIGHT) side->weight = RawWeight(context, *side->position) & context->mask;
}

/* Pass a character over (77E385FD / 77E2F87D): the side moves on and its
   next element is read afresh. Inside an expansion's buffer the character
   counts as used, and after the buffer's last one the side returns to its
   string -- Vista moves on into whatever lies after its buffer (see the file
   header). */
static void SkipCharacter(COMPARE_SIDE *side)
{
    side->remaining--;
    side->weight = INVALID_WEIGHT;
    if (side->expandedFrom != NULL && --side->expansionLeft == 0) {
        side->position = side->expandedFrom + 1;
        side->expandedFrom = NULL;
        return;
    }
    side->position++;
}

/* Both elements used (77E38306): a side reading an expansion goes back to
   its string after the expansion's last character. */
static void AdvanceBoth(COMPARE_SIDE *first, COMPARE_SIDE *second)
{
    COMPARE_SIDE *sides[2];
    int i;
    sides[0] = first;
    sides[1] = second;
    for (i = 0; i < 2; i++) {
        COMPARE_SIDE *side = sides[i];
        if (side->expandedFrom != NULL && --side->expansionLeft == 0) {
            side->position = side->expandedFrom;
            side->expandedFrom = NULL;
        }
        side->position++;
        side->remaining--;
        side->weight = INVALID_WEIGHT;
    }
}

/*---------------------------------------------------------------------------
  Compressions (77E43E0A, one side at a time).
---------------------------------------------------------------------------*/
/* NlsCountOfWCharsWithinRange (77EA070A) as the comparison calls it: how
   many characters from the side's position lie in the compressions' range,
   reading at most what is left of the string (a NUL ends a NUL-terminated
   one), counting at most `wanted` (one more when the locale doubles). */
static int CountCompressionCharacters(const EXNLS_SORT_TABLES *tables, const COMPARE_SIDE *side, int wanted)
{
    const WCHAR *text = side->position;
    int remaining = side->remaining, counted = 0;
    if (tables->hasDoubleCompressions) wanted++;
    while (counted < wanted && remaining != 0) {
        WCHAR character = text[counted];
        if (character == 0 && side->count == NUL_TERMINATED) break;
        if (character > tables->highestCompressionCharacter || character < tables->lowestCompressionCharacter) break;
        counted++;
        remaining--;
    }
    return counted;
}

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
            if (entry->characters[0] == text[0] && entry->characters[1] == text[1]) return &entry->weight;
        }
    }
    return NULL;
}

/* The element's compression, if its character begins one (not kana): three
   characters, then two. A doubling locale whose next character has the same
   weight but for case looks the compression up one character on and takes
   its weight without moving ("ccs" compares as "cs" "cs": the second "c"
   then begins "cs" itself). The compression marks are cleared either way. */
static void ResolveCompression(const COMPARE_CONTEXT *context, COMPARE_SIDE *side)
{
    const EXNLS_SORT_TABLES *tables = context->tables;
    BYTE marks = EXNLS_WEIGHT_SCRIPT(side->weight) == SM_EASTASIA_SPECIAL
                 ? 0 : (BYTE)(EXNLS_WEIGHT_CASE(side->weight) & COMPRESSION_MARKS);
    int inRange = 0, length;

    if (marks != 0) {
        for (length = 3; length >= 2; length--) {
            DWORD entries = length == 3 ? tables->threeCharacterCount : tables->twoCharacterCount;
            BOOL doubled;
            const DWORD *found;
            int counted;
            if (entries == 0) continue;
            /* Counted once, at the longest length tried (Vista keeps it). */
            counted = inRange != 0 ? inRange : CountCompressionCharacters(tables, side, length);
            if (length == 3) inRange = counted;
            if (counted < length) continue;
            doubled = tables->hasDoubleCompressions && counted >= length + 1 &&
                      ((RawWeight(context, side->position[1]) ^ RawWeight(context, side->position[0])) &
                       MASK_DOUBLING) == 0;
            found = FindCompression(tables, doubled ? side->position + 1 : side->position, length);
            if (found == NULL) continue;
            side->weight = *found & context->mask;
            if (!doubled) {
                side->position += length - 1;
                side->remaining -= length - 1;
                /* Inside an expansion's buffer the compression uses up the
                   buffer's characters too, so that the side returns to its
                   string right after the expansion character (see the file
                   header: Vista reads on past its buffer). */
                if (side->expandedFrom != NULL) side->expansionLeft -= length - 1;
            }
            break;
        }
    }
    side->weight &= MASK_RESOLVED;
}

/*---------------------------------------------------------------------------
  The remembered differences.
---------------------------------------------------------------------------*/
static BYTE DiacriticOf(const COMPARE_CONTEXT *context, DWORD weight)
{
    if (context->linguisticDiacritic && EXNLS_WEIGHT_SCRIPT(weight) <= SM_LAST_LINGUISTIC) return NEUTRAL_WEIGHT;
    return EXNLS_WEIGHT_DIACRITIC(weight);
}

static BYTE CaseOf(const COMPARE_CONTEXT *context, DWORD weight)
{
    if (context->linguisticCase && EXNLS_WEIGHT_SCRIPT(weight) <= SM_LAST_LINGUISTIC) return NEUTRAL_WEIGHT;
    return (BYTE)(EXNLS_WEIGHT_CASE(weight) & 0x3F);
}

/* The diacritic weight of an element plus those of the combining marks
   right after it (raw weights; 2 each under LINGUISTIC_IGNOREDIACRITIC),
   the marks used up (77E59A1D): bytes, as Vista adds them. */
static BYTE AddFollowingMarks(const COMPARE_CONTEXT *context, COMPARE_SIDE *side, BYTE diacritic)
{
    while (side->remaining - 1 != 0) {
        WCHAR next = side->position[1];
        DWORD nextWeight;
        if (next == 0 && side->count == NUL_TERMINATED) break;
        nextWeight = RawWeight(context, next);
        if (EXNLS_WEIGHT_SCRIPT(nextWeight) != SM_NONSPACE_MARK) break;
        diacritic = (BYTE)(diacritic + (context->linguisticDiacritic ? NEUTRAL_WEIGHT
                                                                     : EXNLS_WEIGHT_DIACRITIC(nextWeight)));
        side->remaining--;
        side->position++;
    }
    return diacritic;
}

/* Two elements of the same Unicode weight (77E4764F): their diacritics and
   their case, remembered while the state still looks for them. */
static void RememberTies(COMPARE_CONTEXT *context, COMPARE_SIDE *first, COMPARE_SIDE *second)
{
    if (context->state & (STATE_DIACRITIC | STATE_REVERSE_DIACRITIC)) {
        BYTE firstDiacritic = DiacriticOf(context, first->weight);
        BYTE secondDiacritic = DiacriticOf(context, second->weight);
        if (firstDiacritic != secondDiacritic) {
            firstDiacritic = AddFollowingMarks(context, first, firstDiacritic);
            secondDiacritic = AddFollowingMarks(context, second, secondDiacritic);
            if (firstDiacritic != secondDiacritic) {
                context->diacriticResult = firstDiacritic < secondDiacritic ? CSTR_LESS_THAN : CSTR_GREATER_THAN;
                context->state &= ~STATE_DIACRITIC;
            }
        }
    }
    if (context->state & STATE_CASE) {
        BYTE firstCase = CaseOf(context, first->weight);
        BYTE secondCase = CaseOf(context, second->weight);
        if (firstCase != secondCase) {
            context->caseResult = firstCase >= secondCase ? CSTR_GREATER_THAN : CSTR_LESS_THAN;
            context->state &= ~STATE_CASE;
        }
    }
}

/* A combining mark facing something else (77E5948E / 77E598C4): a diacritic
   difference for the side that has it, then passed over. */
static void CombiningMarkAlone(COMPARE_CONTEXT *context, COMPARE_SIDE *side, int resultIfFirst)
{
    if (!context->ignoreNonSpace &&
        (context->diacriticResult == 0 || (context->state & STATE_REVERSE_DIACRITIC))) {
        context->state &= ~STATE_DIACRITIC;
        context->diacriticResult = resultIfFirst;
    }
    SkipCharacter(side);
}

/*---------------------------------------------------------------------------
  Expansions (77E59413 / 77E59844).
---------------------------------------------------------------------------*/
static void EnterExpansion(const COMPARE_CONTEXT *context, COMPARE_SIDE *side)
{
    const EXNLS_SORT_TABLES *tables = context->tables;
    DWORD entry = EXNLS_WEIGHT_ALPHANUMERIC(RawWeight(context, *side->position));   /* Windows 2000 keeps it here */

    if (side->expandedFrom == NULL) side->expandedFrom = side->position;
    side->remaining++;
    if (entry < tables->expansionCount) {
        side->expansion[0] = tables->expansions[entry].first;
        side->expansion[1] = tables->expansions[entry].second;
    } else {
        side->expansion[0] = side->expansion[1] = 0;        /* a damaged table */
    }
    side->expansion[2] = 0;
    side->position = side->expansion;
    side->expansionLeft = 2;
    side->weight = INVALID_WEIGHT;
}

/*---------------------------------------------------------------------------
  Kana and the marks that repeat or lengthen them (77E59210 / 77E595CD).
---------------------------------------------------------------------------*/
/* Gives the side's kana element the kana script's Unicode weight, case
   weight 2 and its four extra weights; a repeat mark (0) or length mark (1)
   takes them from the nearest kana before it -- or the Unicode weight of the
   nearest other character -- looking back past unsortable characters and
   combining marks, stopping at an expansion character. A mark with nothing
   to take gets the weight 0xFFFF and no extra weights. */
static void ApplyKanaWeights(const COMPARE_CONTEXT *context, COMPARE_SIDE *side)
{
    DWORD weight = side->weight;
    BYTE alphanumeric = EXNLS_WEIGHT_ALPHANUMERIC(weight);
    BYTE ownCase = (BYTE)(EXNLS_WEIGHT_CASE(weight) & 0x3F);
    DWORD taken = NO_KANA_WEIGHT;
    const WCHAR *previous;

    side->extra[0] = side->extra[1] = side->extra[2] = side->extra[3] = 0;
    if (alphanumeric > KANA_LENGTH_MARK) {
        side->unicodeWeight = KanaUnicodeWeight(context, alphanumeric);
        side->extra[0] = (BYTE)(ownCase & 0xC6);
        side->extra[1] = 3;
        side->extra[2] = (BYTE)(ownCase & 0xE4);
        side->extra[3] = (BYTE)(ownCase & 0xC5);
    } else {
        for (previous = side->position - 1; previous >= side->start; previous--) {
            DWORD candidate = RawWeight(context, *previous) & context->mask;
            BYTE script = EXNLS_WEIGHT_SCRIPT(candidate);
            taken = candidate;
            if (script < SM_EASTASIA_SPECIAL) {
                taken = NO_KANA_WEIGHT;
                if (script == SM_EXPANSION) break;
                continue;
            }
            if (script == SM_EASTASIA_SPECIAL) {
                BYTE candidateCase;
                WORD kanaWeight;
                if (EXNLS_WEIGHT_ALPHANUMERIC(candidate) <= KANA_LENGTH_MARK) {
                    taken = NO_KANA_WEIGHT;
                    continue;
                }
                kanaWeight = KanaUnicodeWeight(context, EXNLS_WEIGHT_ALPHANUMERIC(candidate));
                candidateCase = (BYTE)(EXNLS_WEIGHT_CASE(candidate) & 0x3F);
                side->extra[0] = (BYTE)(candidateCase & 0xC6);
                side->extra[2] = (BYTE)(candidateCase & 0xE4);
                taken = (candidate & 0xFFFF0000UL) | kanaWeight;
                if (alphanumeric == 0) {
                    /* Repeat mark: the kana again. */
                    side->unicodeWeight = kanaWeight;
                    side->extra[1] = 4;
                    side->extra[3] = (BYTE)(candidateCase & 0xC5);
                } else {
                    /* Length mark: the kana's vowel, the mark's own fourth weight. */
                    side->unicodeWeight = (WORD)(taken & KANA_VOWEL_MASK);
                    side->extra[1] = 5;
                    side->extra[3] = (BYTE)(ownCase & 0xC5);
                }
                break;
            }
            side->unicodeWeight = UnicodeWeightOf(context, candidate);
            break;
        }
        if (taken == NO_KANA_WEIGHT) {
            side->extra[0] = side->extra[1] = side->extra[2] = side->extra[3] = 0;
            side->unicodeWeight = (WORD)NO_KANA_WEIGHT;
            side->weight = NO_KANA_WEIGHT;
            return;
        }
    }
    /* The element now: the kana's Unicode weight, its own diacritic weight,
       case weight 2. */
    side->weight = (side->weight & 0x00FF0000UL) | ((DWORD)NEUTRAL_WEIGHT << 24) | side->unicodeWeight;
}

static BOOL HasExtraWeights(const COMPARE_SIDE *side, int row)
{
    return side->extra[row] != 0;
}

/* Kana against a non-kana element: the side with extra weights is greater
   in each row not decided yet (77E593BA / 77E5977F). */
static void RememberOneSidedExtra(COMPARE_CONTEXT *context, const COMPARE_SIDE *side, int result)
{
    int row;
    for (row = 0; row < 4; row++)
        if (context->extraResult[row] == 0 && HasExtraWeights(side, row)) context->extraResult[row] = (BYTE)result;
}

/* Kana against kana (77E597D5): each row not decided yet, compared. */
static void RememberExtraDifferences(COMPARE_CONTEXT *context, const COMPARE_SIDE *first, const COMPARE_SIDE *second)
{
    int row;
    for (row = 0; row < 4; row++)
        if (context->extraResult[row] == 0 && first->extra[row] != second->extra[row])
            context->extraResult[row] = (BYTE)(first->extra[row] < second->extra[row] ? CSTR_LESS_THAN
                                                                                       : CSTR_GREATER_THAN);
}

/*---------------------------------------------------------------------------
  Punctuation under word sort (77E02850 / 77E477A4).
---------------------------------------------------------------------------*/
/* The first string's punctuation facing something else (the second
   string's punctuation is handled with both, below): it does not take part,
   and the first string is the greater in punctuation unless that is already
   decided. */
static void FirstPunctuation(COMPARE_CONTEXT *context, COMPARE_SIDE *first, BYTE secondScript)
{
    if (context->punctuationSettled) {
        SkipCharacter(first);
        return;
    }
    if (context->stringSort || secondScript == SM_PUNCTUATION) return;
    if (context->punctuationLaterResult != 0) {
        context->punctuationLaterResult = CSTR_GREATER_THAN;
        context->punctuationSettled = TRUE;
    } else {
        context->punctuationResult = CSTR_GREATER_THAN;
    }
    SkipCharacter(first);
}

/* The second string's punctuation: alone, the second string is the greater;
   facing the first string's punctuation, the two are compared -- alphanumeric
   weight, then case -- unless something is already decided; either way
   punctuation is not looked at again. */
static void SecondPunctuation(COMPARE_CONTEXT *context, COMPARE_SIDE *first, COMPARE_SIDE *second, BYTE firstScript)
{
    if (context->punctuationSettled) {
        SkipCharacter(second);
        return;
    }
    if (context->stringSort) return;
    if (firstScript != SM_PUNCTUATION) {
        if (context->punctuationResult != 0) {
            context->punctuationResult = CSTR_LESS_THAN;
            context->punctuationSettled = TRUE;
        } else {
            context->punctuationLaterResult = CSTR_LESS_THAN;
        }
        SkipCharacter(second);
        return;
    }
    if (context->punctuationResult != 0) {
        context->punctuationResult = CSTR_LESS_THAN;
    } else if (context->punctuationLaterResult != 0) {
        context->punctuationLaterResult = CSTR_GREATER_THAN;
    } else if (EXNLS_WEIGHT_ALPHANUMERIC(first->weight) != EXNLS_WEIGHT_ALPHANUMERIC(second->weight)) {
        context->punctuationResult = EXNLS_WEIGHT_ALPHANUMERIC(first->weight) < EXNLS_WEIGHT_ALPHANUMERIC(second->weight)
                                     ? CSTR_LESS_THAN : CSTR_GREATER_THAN;
    } else {
        BYTE firstCase = CaseOf(context, first->weight);
        BYTE secondCase = CaseOf(context, second->weight);
        if (firstCase < secondCase) context->punctuationResult = CSTR_LESS_THAN;
        else if (firstCase > secondCase) context->punctuationResult = CSTR_GREATER_THAN;
    }
    SkipCharacter(first);
    context->punctuationSettled = TRUE;
    SkipCharacter(second);
}

/*---------------------------------------------------------------------------
  The end.
---------------------------------------------------------------------------*/
/* What is left of the longer string (77E37BA9): the longer string is the
   greater (`result`) if it holds anything sortable -- a combining mark only
   while no diacritic difference is remembered, symbols and punctuation only
   without NORM_IGNORESYMBOLS. 0 when nothing there decides. */
static int CompareRemainder(const COMPARE_CONTEXT *context, COMPARE_SIDE *side, int result)
{
    while (!AtEnd(side)) {
        BYTE script = EXNLS_WEIGHT_SCRIPT(RawWeight(context, *side->position));
        if (script == SM_NONSPACE_MARK) {
            if (!context->ignoreNonSpace && context->diacriticResult == 0) return result;
        } else if (script != SM_UNSORTABLE) {
            if (script < SM_PUNCTUATION || script > SM_LAST_SYMBOL || !context->ignoreSymbols) return result;
        }
        /* An expansion's buffer ends with its terminating 0: the rest of
           the string follows (see the file header). */
        if (side->expandedFrom != NULL && side->position == &side->expansion[1]) {
            side->position = side->expandedFrom;
            side->expandedFrom = NULL;
        }
        side->position++;
        side->remaining--;
    }
    return 0;
}

/* The remembered differences, in Vista's order (77E37BD0 / 77E30B2D). */
static int RememberedResult(const COMPARE_CONTEXT *context)
{
    if (context->diacriticResult != 0) return context->diacriticResult;
    if (context->caseResult != 0) return context->caseResult;
    if (!context->ignoreNonSpace) {
        if (context->extraResult[0] != 0) return context->extraResult[0];
        if (context->extraResult[1] != 0) return context->extraResult[1];
    }
    if (context->extraResult[2] != 0) return context->extraResult[2];
    if (context->extraResult[3] != 0) return context->extraResult[3];
    if (context->punctuationResult != 0) return context->punctuationResult;
    if (context->punctuationLaterResult != 0) return context->punctuationLaterResult;
    return CSTR_EQUAL;
}

/*---------------------------------------------------------------------------
  LongCompareStringW.
---------------------------------------------------------------------------*/
/* `count`: the caller's count; `stopAtNul`: the string also ends at a NUL
   (Vista: a negative count, or the internal flag 0x10000000, which keeps the
   count as the most to read). */
static void InitializeSide(COMPARE_SIDE *side, LPCWSTR text, int count, BOOL stopAtNul)
{
    side->start = side->position = text;
    side->remaining = count < 0 ? NUL_TERMINATED : count;
    side->count = (count < 0 || stopAtNul) ? NUL_TERMINATED : count;
    side->weight = INVALID_WEIGHT;
    side->unicodeWeight = 0;
    side->extra[0] = side->extra[1] = side->extra[2] = side->extra[3] = 0;
    side->expandedFrom = NULL;
    side->expansionLeft = 0;
}

static void InitializeContext(COMPARE_CONTEXT *context, const EXNLS_SORT_TABLES *tables, DWORD flags)
{
    DWORD diacriticState = tables->reverseDiacritics ? STATE_REVERSE_DIACRITIC : STATE_DIACRITIC;

    context->tables = tables;
    context->ignoreNonSpace = (flags & CMP_NORM_IGNORENONSPACE) != 0;
    context->ignoreSymbols = (flags & CMP_NORM_IGNORESYMBOLS) != 0;
    context->stringSort = (flags & CMP_SORT_STRINGSORT) != 0;
    context->linguisticCase = (flags & CMP_LINGUISTIC_IGNORECASE) != 0;
    context->linguisticDiacritic = (flags & CMP_LINGUISTIC_IGNOREDIACRITIC) != 0;
    context->korean = tables->koreanScriptOrder;
    context->punctuationSettled = context->ignoreSymbols;
    context->diacriticResult = context->caseResult = 0;
    context->punctuationResult = context->punctuationLaterResult = 0;
    context->extraResult[0] = context->extraResult[1] = context->extraResult[2] = context->extraResult[3] = 0;

    switch (flags & (CMP_NORM_IGNORECASE | CMP_NORM_IGNORENONSPACE)) {
    case 0:
        context->mask = MASK_NONE;
        context->state = diacriticState | STATE_CASE | STATE_ALWAYS;
        break;
    case CMP_NORM_IGNORECASE:
        context->mask = MASK_CASE;
        context->state = diacriticState | STATE_CASE | STATE_ALWAYS;
        break;
    case CMP_NORM_IGNORENONSPACE:
        context->mask = MASK_DIACRITIC;
        context->state = STATE_CASE | STATE_ALWAYS;
        break;
    default:
        context->mask = MASK_CASE_DIACRITIC;
        context->state = STATE_CASE | STATE_ALWAYS;
        break;
    }
    switch (flags & (CMP_NORM_IGNOREKANATYPE | CMP_NORM_IGNOREWIDTH)) {
    case CMP_NORM_IGNOREKANATYPE:
        context->mask &= MASK_KANA;
        break;
    case CMP_NORM_IGNOREWIDTH:
        context->mask &= MASK_WIDTH;
        if (flags & CMP_NORM_IGNORECASE) context->state &= ~STATE_CASE;
        break;
    case CMP_NORM_IGNOREKANATYPE | CMP_NORM_IGNOREWIDTH:
        context->mask &= MASK_KANA_WIDTH;
        if (flags & CMP_NORM_IGNORECASE) context->state &= ~STATE_CASE;
        break;
    default:
        break;
    }
}

/* Without compressions, a common prefix of identical characters is passed
   at once (77E37933). TRUE when the two strings are identical. */
static BOOL SkipIdenticalPrefix(COMPARE_SIDE *first, COMPARE_SIDE *second)
{
    while (first->remaining != 0) {
        WCHAR a = *first->position, b;
        if (a == 0 && first->count == NUL_TERMINATED) break;
        if (second->remaining == 0) break;
        b = *second->position;
        if (b == 0 && second->count == NUL_TERMINATED) break;
        if (a != b) break;
        first->position++;
        second->position++;
        first->remaining--;
        second->remaining--;
    }
    return AtEnd(first) && AtEnd(second);
}

static int CompareSides(COMPARE_CONTEXT *context, COMPARE_SIDE *first, COMPARE_SIDE *second)
{
    for (;;) {
        BYTE firstScript, secondScript;

        /* Where a string ends, what is left of the other decides. */
        if (AtEnd(first) || AtEnd(second)) {
            int decided = 0;
            if (!AtEnd(first)) decided = CompareRemainder(context, first, CSTR_GREATER_THAN);
            else if (!AtEnd(second)) decided = CompareRemainder(context, second, CSTR_LESS_THAN);
            return decided != 0 ? decided : RememberedResult(context);
        }

        FetchWeight(context, first);
        FetchWeight(context, second);
        if (context->tables->hasCompressions) {
            ResolveCompression(context, first);
            ResolveCompression(context, second);
        }

        firstScript = EXNLS_WEIGHT_SCRIPT(first->weight);
        if (first->weight == second->weight &&
            !(firstScript >= SM_EXPANSION && firstScript <= SM_EXTENSION_A)) {
            AdvanceBoth(first, second);
            continue;
        }
        secondScript = EXNLS_WEIGHT_SCRIPT(second->weight);
        first->unicodeWeight = UnicodeWeightOf(context, first->weight);
        second->unicodeWeight = UnicodeWeightOf(context, second->weight);
        if (first->unicodeWeight == second->unicodeWeight &&
            (firstScript < SM_EXPANSION || firstScript > SM_LAST_SYMBOL)) {
            RememberTies(context, first, second);
            AdvanceBoth(first, second);
            continue;
        }

        /* Characters that are passed over. */
        if (firstScript == SM_UNSORTABLE) SkipCharacter(first);
        if (secondScript == SM_UNSORTABLE) SkipCharacter(second);
        if (context->ignoreNonSpace) {
            if (firstScript == SM_NONSPACE_MARK) SkipCharacter(first);
            if (secondScript == SM_NONSPACE_MARK) SkipCharacter(second);
        }
        if (context->ignoreSymbols) {
            if (firstScript == SM_PUNCTUATION) SkipCharacter(first);
            if (secondScript == SM_PUNCTUATION) SkipCharacter(second);
        }
        if (first->weight == INVALID_WEIGHT || second->weight == INVALID_WEIGHT) continue;

        /* The first string's special elements. */
        switch (firstScript) {
        case SM_NONSPACE_MARK:
            CombiningMarkAlone(context, first, CSTR_GREATER_THAN);
            break;
        case SM_EXPANSION:
            EnterExpansion(context, first);
            break;
        case SM_EASTASIA_SPECIAL:
            if (secondScript == SM_EXPANSION) break;            /* the second string expands first */
            ApplyKanaWeights(context, first);
            if (secondScript == SM_PUNCTUATION) {
                if (!context->stringSort && !context->punctuationSettled) {
                    first->weight = INVALID_WEIGHT;             /* recomputed once that is passed */
                    break;
                }
            } else if (secondScript == SM_EASTASIA_SPECIAL) {
                break;                                          /* compared with the second's below */
            }
            RememberOneSidedExtra(context, first, CSTR_GREATER_THAN);
            break;
        case SM_PUNCTUATION:
            FirstPunctuation(context, first, secondScript);
            break;
        default:
            if (firstScript >= SM_FIRST_SYMBOL && firstScript <= SM_LAST_SYMBOL && context->ignoreSymbols)
                SkipCharacter(first);
            break;
        }

        /* The second string's. */
        switch (secondScript) {
        case SM_NONSPACE_MARK:
            CombiningMarkAlone(context, second, CSTR_LESS_THAN);
            break;
        case SM_EXPANSION:
            EnterExpansion(context, second);
            break;
        case SM_EASTASIA_SPECIAL:
            if (firstScript == SM_EXPANSION) break;
            ApplyKanaWeights(context, second);
            if (firstScript == SM_PUNCTUATION && !context->stringSort) {
                if (first->weight == INVALID_WEIGHT) break;      /* to the end of this round */
            } else if (firstScript == SM_EASTASIA_SPECIAL) {
                RememberExtraDifferences(context, first, second);
                break;
            }
            RememberOneSidedExtra(context, second, CSTR_LESS_THAN);
            break;
        case SM_PUNCTUATION:
            SecondPunctuation(context, first, second, firstScript);
            break;
        default:
            if (secondScript >= SM_FIRST_SYMBOL && secondScript <= SM_LAST_SYMBOL && context->ignoreSymbols)
                SkipCharacter(second);
            break;
        }

        if (first->weight == INVALID_WEIGHT || second->weight == INVALID_WEIGHT) {
            /* Korean recomputes a kana passed by while the other side moved
               on (77E027FF). */
            if (context->korean) {
                if (firstScript == SM_EASTASIA_SPECIAL) first->weight = INVALID_WEIGHT;
                else if (secondScript == SM_EASTASIA_SPECIAL) second->weight = INVALID_WEIGHT;
            }
            continue;
        }
        if (first->unicodeWeight == second->unicodeWeight) {
            RememberTies(context, first, second);
            AdvanceBoth(first, second);
            continue;
        }
        return first->unicodeWeight < second->unicodeWeight ? CSTR_LESS_THAN : CSTR_GREATER_THAN;
    }
}

/*---------------------------------------------------------------------------
  The entry point: CompareStringEx with LINGUISTIC_* flags, after
  exnls_linguistic.c checked the flags as LongCompareStringW does.
---------------------------------------------------------------------------*/
int ExNlsLinguisticCompareString(LCID locale, DWORD flags, LPCWSTR first, int firstCount,
                                 LPCWSTR second, int secondCount)
{
    LCID resolvedLocale = ExNlsResolveLocale(locale);
    const EXNLS_SORT_TABLES *tables = resolvedLocale != 0 ? ExNlsSortTables(resolvedLocale) : NULL;
    COMPARE_CONTEXT context;
    COMPARE_SIDE firstSide, secondSide;

    if (tables == NULL) {                         /* Windows 2000 cannot sort in the locale */
        if (resolvedLocale == 0) SetLastError(ERROR_INVALID_PARAMETER_CODE);
        return 0;
    }
    InitializeSide(&firstSide, first, firstCount, (flags & CMP_STOP_AT_NUL) != 0);
    InitializeSide(&secondSide, second, secondCount, (flags & CMP_STOP_AT_NUL) != 0);
    if (!tables->hasCompressions && SkipIdenticalPrefix(&firstSide, &secondSide)) return CSTR_EQUAL;
    InitializeContext(&context, tables, flags);
    return CompareSides(&context, &firstSide, &secondSide);
}
