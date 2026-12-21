/*===========================================================================
  exnls_sortkey.c -- Windows Vista's sort keys with LINGUISTIC_IGNORECASE and
                     LINGUISTIC_IGNOREDIACRITIC, over Windows 2000's sorting
                     weights.

  LCMapStringEx(LCMAP_SORTKEY) turns a string into bytes that compare, with
  memcmp, as the locale sorts the string. Windows Vista added two flags that
  change the weights the key is built from (exnls_linguistic.c checks them);
  every other sort key is Windows 2000's own (LCMapStringW). This module is
  the port of Windows Vista SP2's MapSortKey (kernel32 6.0.6002.18005,
  77E3D85D, read with Microsoft's symbols), the routine LCMapStringWorker
  (77E3B42D) calls for LCMAP_SORTKEY, reading Windows 2000's tables -- the
  same weights, compressions, expansions, French and Korean rules Windows
  2000's own LCMapStringW sorts with in this process (exnls_sorttables.c).

  THE KEY
  -------
  Each character of the string adds to five sections, which are written one
  after the other, each followed by a 01 byte, and the key ends with 00:

    1. Unicode weights  two bytes per sorting element: the script member,
                        then the alphanumeric weight;
    2. diacritics       one byte per element; trailing weights of 2 or less
                        dropped (French: leading ones, the section reversed);
    3. case             one byte per element, masked by the flags; trailing
                        weights of 2 or less dropped;
    4. extra weights    kana only: four rows (small/large, kana type, ...),
                        each followed by its separator, trailing "nothing
                        special" values dropped;
    5. special weights  punctuation under word sort: four bytes each, its
                        position in section 1 and its weight.

  What a character adds depends on its script member (the second byte of its
  weight):

    0  unsortable        nothing;
    1  combining mark    its diacritic weight added to the previous
                         element's (a diacritic of its own when there is
                         none);
    2  expansion         the elements of the characters it sorts as;
    3  kana and marks    a kana: the kana script's Unicode weight and its
                         extra weights; a repeat or length mark: the weight
                         of the nearest kana before it (or of the nearest
                         other character), 0xFFFF when there is none;
    6  punctuation       a special weight (word sort), or an element like a
                         symbol (SORT_STRINGSORT);
    7..12 symbols        an element, unless NORM_IGNORESYMBOLS;
    13 and up            an element -- or, in a locale with compressions,
                         the element of the compression it begins (Spanish
                         "ch", Hungarian "dzs"; doubled in Hungarian: "ccs"
                         sorts as "cs" "cs").

  THE TWO FLAGS
  -------------
  LINGUISTIC_IGNORECASE gives every element whose script member is at most
  0x14 (Latin, Greek, Cyrillic, Armenian, Hebrew, Arabic, Devanagari ...) the
  case weight 2, "no case", instead of its own; LINGUISTIC_IGNOREDIACRITIC
  does the same for its diacritic weight -- and a combining mark then adds 2,
  not its own weight, to the element before it (so "e" + U+0301 still keys
  apart from U+00E9, as on Vista). Kana keep case weight 2 and take the
  diacritic rule; punctuation and symbols keep their own weights.

  WHAT DIFFERS FROM VISTA'S DATA, AND HOW THIS PORT FOLLOWS IT
  ------------------------------------------------------------
  * Windows 2000 keeps an expansion character's entry number in its
    alphanumeric weight (Vista's tables, in the diacritic weight), and has
    one expansion table (Vista, a second one for its Korean sort).
  * Windows 2000's compressions are of two and three characters, marked by
    0x80 / 0xC0 in the case weight; Vista's engine, given those marks, tries
    longer ones first (none here), then three, then two -- what Windows
    2000's own engine tries. Windows 2000's compression tables are in no
    order and are searched from the start (Vista halves sorted tables: the
    same entry is found, no table holding a sequence twice).
  * No character of Windows 2000's tables has the script members Vista uses
    for old Hangul jamo (4) and for its CJK Extension A ideographs (5); those
    two paths keep Vista's handling of a character that has them, without
    Vista's jamo composition (MapOldHangulSortKey), which needs Vista's jamo
    tables -- with Windows 2000's data the paths are never taken.
  * Korean: Vista's node flag 0x4000 selects its Korean script order; Windows
    2000 applies its own to every Korean locale (LANGID 0x0412), with the
    order InitKoreanWeights builds -- the one used here.
  * Hungarian doubling at the very end of a counted string: Vista's lookup of
    the doubled form reads the character after the count; this port reads
    nothing outside the caller's string and finds no compression there.

  Results and errors are Vista's: the key's length (or, with no buffer, the
  length it needs), ERROR_INSUFFICIENT_BUFFER when a section does not fit,
  ERROR_INVALID_PARAMETER for a source too long to key, ERROR_OUTOFMEMORY
  when its work space cannot be allocated, and the locale's own error when
  Windows 2000 cannot sort in it. LCMAP_BYTEREV reverses each pair of bytes
  of the key, as LCMapStringWorker (77E60F0C) does after MapSortKey.
===========================================================================*/
#include "exnls_private.h"

/* Flags (winnls.h), and bit 18, which MapSortKey reads as "the source's
   count reaches past its last character" for Hungarian doubling. */
#define KEY_NORM_IGNORECASE              0x00000001UL
#define KEY_NORM_IGNORENONSPACE          0x00000002UL
#define KEY_NORM_IGNORESYMBOLS           0x00000004UL
#define KEY_LINGUISTIC_IGNORECASE        0x00000010UL
#define KEY_LINGUISTIC_IGNOREDIACRITIC   0x00000020UL
#define KEY_LCMAP_BYTEREV                0x00000800UL
#define KEY_SORT_STRINGSORT              0x00001000UL
#define KEY_NORM_IGNOREKANATYPE          0x00010000UL
#define KEY_NORM_IGNOREWIDTH             0x00020000UL
#define KEY_DOUBLING_REACHES_END         0x00040000UL

#define ERROR_INSUFFICIENT_BUFFER_CODE   122UL
#define ERROR_OUTOFMEMORY_CODE           14UL
#define ERROR_INVALID_PARAMETER_CODE     87UL

/* Script members (the second byte of a weight). */
#define SM_UNSORTABLE                    0
#define SM_NONSPACE_MARK                 1
#define SM_EXPANSION                     2
#define SM_EASTASIA_SPECIAL              3
#define SM_JAMO_SPECIAL                  4
#define SM_EXTENSION_A                   5
#define SM_PUNCTUATION                   6
#define SM_LAST_SYMBOL                   12
#define SM_LAST_LINGUISTIC               0x14       /* the flags apply up to this member */

#define NEUTRAL_WEIGHT                   2          /* "no case" / "no diacritic"        */
#define KANA_SCRIPT_MEMBER               0x22       /* the kana's Unicode weight script  */
#define KANA_LENGTH_MARK                 1          /* alphanumeric weight of the mark   */
#define KANA_VOWEL_MASK                  0xFF87     /* a length mark keeps the vowel     */
#define NO_UNICODE_WEIGHT                0xFFFF     /* a mark with nothing to take        */
#define WORK_HEAP_ZERO_MEMORY            0x00000008UL  /* HEAP_ZERO_MEMORY, as Vista allocates */

/* Section separators and the kana rows' separators and "nothing special"
   values (kernel32's pXWSeparator / pXWDrop, the same in Windows 2000). */
#define SECTION_SEPARATOR                0x01
#define KEY_END                          0x00
static const BYTE g_extraRowSeparator[4] = { 0xFF, 0x02, 0xFF, 0xFF };
static const BYTE g_extraRowDrop[4]      = { 0xC6, 0x03, 0xE4, 0xC5 };

/* MapSortKey's work space: up to 0x40 characters on its stack, more from the
   heap (64 KB-th of the largest count it accepts); stride = 3 per character. */
#define STACK_KEY_CHARACTERS             0x40
#define LARGEST_KEYED_COUNT              0x025ED097
#define WORK_BYTES_PER_CHARACTER         0x36
#define STRIDE_PER_CHARACTER             3

/* Compressions: the lengths Vista tries for each mark, longest first. */
#define COMPRESSION_MARKS                0xC0
#define DOUBLING_IGNORED_CASE_BITS       0xE7FFFFFFUL

/*---------------------------------------------------------------------------
  The work space: the five sections as they are built.
---------------------------------------------------------------------------*/
typedef struct _SORT_KEY_WORK {
    const EXNLS_SORT_TABLES *tables;
    DWORD        flags;
    BYTE         caseMask;              /* what the case flags leave of a case weight   */
    BOOL         ignoreSymbols;
    BOOL         stringSort;
    BOOL         linguisticCase;
    BOOL         linguisticDiacritic;
    BOOL         korean;                /* Korean's script order                         */
    const WCHAR *sourceStart;
    int          sourceCount;
    DWORD        stride;                /* bytes of each extra-weight row                */
    WORD        *unicodeStart, *unicode;       /* section 1, one WORD per element        */
    BYTE        *diacriticStart, *diacritic;   /* section 2                              */
    BYTE        *caseStart, *caseWeight;       /* section 3                              */
    BYTE        *extraStart, *extra;           /* section 4: row 0; rows 1..3 at +stride */
    BYTE        *specialStart, *special;       /* section 5, four bytes per entry        */
} SORT_KEY_WORK;

static DWORD WeightOf(const SORT_KEY_WORK *work, WCHAR character)
{
    return work->tables->weights[character];
}

/* The section-1 weight of a sorting weight: its low WORD, with the script
   member replaced by its place in Korean's order for a Korean locale. */
static WORD UnicodeWeightOf(const SORT_KEY_WORK *work, DWORD weight)
{
    if (!work->korean) return (WORD)weight;
    return (WORD)(((WORD)work->tables->koreanScriptWeights[EXNLS_WEIGHT_SCRIPT(weight)] << 8) |
                  EXNLS_WEIGHT_ALPHANUMERIC(weight));
}

/* The diacritic and case weights an element gets (LINGUISTIC_* applied to
   script members up to 0x14), the case masked by the flags. */
static BYTE DiacriticOf(const SORT_KEY_WORK *work, DWORD weight)
{
    if (work->linguisticDiacritic && EXNLS_WEIGHT_SCRIPT(weight) <= SM_LAST_LINGUISTIC) return NEUTRAL_WEIGHT;
    return EXNLS_WEIGHT_DIACRITIC(weight);
}

static BYTE CaseOf(const SORT_KEY_WORK *work, DWORD weight)
{
    BYTE caseWeight = (work->linguisticCase && EXNLS_WEIGHT_SCRIPT(weight) <= SM_LAST_LINGUISTIC)
                      ? NEUTRAL_WEIGHT : (BYTE)(EXNLS_WEIGHT_CASE(weight) & 0x3F);
    return (BYTE)(caseWeight & work->caseMask);
}

/* One element of a letter, digit, expansion part or compression. */
static void AppendElement(SORT_KEY_WORK *work, DWORD weight)
{
    *work->unicode++ = UnicodeWeightOf(work, weight);
    *work->diacritic++ = DiacriticOf(work, weight);
    *work->caseWeight++ = CaseOf(work, weight);
}

/* The four extra weights of a kana, from its masked case weight. */
static void AppendKanaExtraWeights(SORT_KEY_WORK *work, BYTE maskedCase, BYTE kanaType, BYTE fourthRowCase)
{
    work->extra[0] = (BYTE)((maskedCase & 0xC6) | 0xC4);
    work->extra[work->stride] = kanaType;
    work->extra[work->stride * 2] = (BYTE)((maskedCase & 0xE4) | 0xC4);
    work->extra[work->stride * 3] = (BYTE)((fourthRowCase & 0xC5) | 0xC4);
    work->extra++;
}

/* The kana's own section-1 weight: the kana script with its alphanumeric
   weight (Korean: the kana script's place in Korean's order). */
static WORD KanaUnicodeWeight(const SORT_KEY_WORK *work, BYTE alphanumeric)
{
    BYTE script = work->korean ? work->tables->koreanScriptWeights[KANA_SCRIPT_MEMBER] : KANA_SCRIPT_MEMBER;
    return (WORD)(((WORD)script << 8) | alphanumeric);
}

/*---------------------------------------------------------------------------
  The characters with script members below 13.
---------------------------------------------------------------------------*/
/* An expansion character: the elements of what it sorts as; a second part
   that is itself an expansion sorts as its own parts (MapSortKey 77E3E6B0). */
static void AppendExpansion(SORT_KEY_WORK *work, DWORD weight)
{
    const EXNLS_SORT_TABLES *tables = work->tables;
    DWORD entry = EXNLS_WEIGHT_ALPHANUMERIC(weight);       /* Windows 2000 keeps the entry here */
    DWORD second;

    if (entry >= tables->expansionCount) return;           /* a damaged table: nothing to add */
    AppendElement(work, WeightOf(work, tables->expansions[entry].first));
    for (;;) {
        second = WeightOf(work, tables->expansions[entry].second);
        if (EXNLS_WEIGHT_SCRIPT(second) != SM_EXPANSION) break;
        entry = EXNLS_WEIGHT_ALPHANUMERIC(second);
        if (entry >= tables->expansionCount) return;
        AppendElement(work, WeightOf(work, tables->expansions[entry].first));
    }
    AppendElement(work, second);
}

/* Kana (script member 3), at `position` of the source (77E10700): a kana adds
   the kana script's weight and its extra weights; a repeat mark (0) or length
   mark (1) takes the weight of the nearest kana before it -- or of the nearest
   other character -- looking back past unsortable characters and combining
   marks, stopping at an expansion character. A mark with nothing to take
   adds only a Unicode weight of 0xFFFF. */
static void AppendKanaOrMark(SORT_KEY_WORK *work, const WCHAR *position, DWORD weight)
{
    BYTE ownCase = (BYTE)(EXNLS_WEIGHT_CASE(weight) & work->caseMask);
    BYTE alphanumeric = EXNLS_WEIGHT_ALPHANUMERIC(weight);
    const WCHAR *previous;

    if (alphanumeric > KANA_LENGTH_MARK) {
        *work->unicode = KanaUnicodeWeight(work, alphanumeric);
        AppendKanaExtraWeights(work, ownCase, 3, ownCase);
    } else {
        *work->unicode = NO_UNICODE_WEIGHT;
        for (previous = position - 1; previous >= work->sourceStart; previous--) {
            DWORD candidate = WeightOf(work, *previous);
            BYTE script = EXNLS_WEIGHT_SCRIPT(candidate);
            if (script == SM_EXPANSION) break;
            if (script < SM_EASTASIA_SPECIAL) continue;     /* unsortable, combining mark */
            if (script == SM_EASTASIA_SPECIAL) {
                BYTE candidateCase;
                if (EXNLS_WEIGHT_ALPHANUMERIC(candidate) <= KANA_LENGTH_MARK) continue;
                candidateCase = (BYTE)(EXNLS_WEIGHT_CASE(candidate) & work->caseMask);
                *work->unicode = KanaUnicodeWeight(work, EXNLS_WEIGHT_ALPHANUMERIC(candidate));
                if (alphanumeric == 0) {
                    /* Repeat mark: the kana again. */
                    AppendKanaExtraWeights(work, candidateCase, 4, candidateCase);
                } else {
                    /* Length mark: the kana's vowel, the mark's own fourth row. */
                    *work->unicode &= KANA_VOWEL_MASK;
                    AppendKanaExtraWeights(work, candidateCase, 5, ownCase);
                }
            } else {
                *work->unicode = UnicodeWeightOf(work, candidate);
            }
            break;
        }
        if (*work->unicode == NO_UNICODE_WEIGHT) {
            work->unicode++;                                /* no diacritic, no case */
            return;
        }
    }
    work->unicode++;
    *work->diacritic++ = DiacriticOf(work, weight);         /* the mark's own diacritic rule */
    *work->caseWeight++ = NEUTRAL_WEIGHT;
}

/* A combining mark (77E5EACD): its diacritic weight -- 2 under
   LINGUISTIC_IGNOREDIACRITIC -- added to the last element's, or a diacritic
   of its own when there is no element yet. */
static void AddCombiningMark(SORT_KEY_WORK *work, DWORD weight)
{
    BYTE added = work->linguisticDiacritic ? NEUTRAL_WEIGHT : EXNLS_WEIGHT_DIACRITIC(weight);
    if (work->diacritic > work->diacriticStart) work->diacritic[-1] = (BYTE)(work->diacritic[-1] + added);
    else *work->diacritic++ = added;
}

/* Punctuation under word sort (77DF5AC9): a special weight -- the element
   position it stands at, and its weight -- instead of an element. */
static void AppendSpecialWeight(SORT_KEY_WORK *work, DWORD weight)
{
    DWORD position = (DWORD)(work->unicode - work->unicodeStart);
    work->special[0] = (BYTE)((((position * 4) + 4) >> 8) | 0x80);
    work->special[1] = (BYTE)(((position + 1) << 2) | 3);
    work->special[2] = EXNLS_WEIGHT_ALPHANUMERIC(weight);
    work->special[3] = EXNLS_WEIGHT_SCRIPT(weight);
    work->special += 4;
}

/* A symbol, or punctuation under SORT_STRINGSORT (77E3DBD0): an element with
   the symbol's own diacritic and case weights, unless NORM_IGNORESYMBOLS. */
static void AppendSymbol(SORT_KEY_WORK *work, DWORD weight)
{
    if (work->ignoreSymbols) return;
    *work->unicode++ = UnicodeWeightOf(work, weight);
    *work->diacritic++ = EXNLS_WEIGHT_DIACRITIC(weight);
    *work->caseWeight++ = (BYTE)((EXNLS_WEIGHT_CASE(weight) & work->caseMask) & 0x3F);
}

/* Old Hangul jamo and CJK Extension A (script members 4 and 5): no
   character of Windows 2000's tables has them; Vista's handling of one that
   does, without jamo composition (see the file header). */
static void AppendJamo(SORT_KEY_WORK *work, DWORD weight)
{
    BYTE alphanumeric = EXNLS_WEIGHT_ALPHANUMERIC(weight);
    BYTE high = work->korean ? work->tables->koreanScriptWeights[alphanumeric] : alphanumeric;
    *work->unicode++ = (WORD)(((WORD)high << 8) | EXNLS_WEIGHT_DIACRITIC(weight));
    *work->diacritic++ = NEUTRAL_WEIGHT;
    *work->caseWeight++ = (BYTE)(EXNLS_WEIGHT_CASE(weight) & 0x3F);
}

/* Vista writes the script 0xFD (0 - 3) before an Extension A ideograph, or in
   its Korean order the place of member 0xFE. */
static void AppendExtensionA(SORT_KEY_WORK *work, DWORD weight)
{
    BYTE script = work->korean ? work->tables->koreanScriptWeights[0xFE] : 0xFD;
    *work->unicode++ = (WORD)(((WORD)script << 8) | 0xFF);
    *work->unicode++ = (WORD)(((WORD)EXNLS_WEIGHT_ALPHANUMERIC(weight) << 8) | EXNLS_WEIGHT_DIACRITIC(weight));
    *work->diacritic++ = NEUTRAL_WEIGHT;
    *work->caseWeight++ = NEUTRAL_WEIGHT;
}

/*---------------------------------------------------------------------------
  Compressions (MapSortKey 77E5F4CA / 77E5FA21).
---------------------------------------------------------------------------*/
/* NlsCountOfWCharsWithinRange (77EA070A) as MapSortKey calls it: how many
   characters from `text`, reading at most `remaining`, lie in the
   compressions' range, counting at most `wanted` (one more when the locale
   doubles compressions). */
static int CountCompressionCharacters(const EXNLS_SORT_TABLES *tables, const WCHAR *text, int remaining, int wanted)
{
    int counted = 0;
    if (tables->hasDoubleCompressions) wanted++;
    while (counted < wanted && remaining > 0 &&
           text[counted] >= tables->lowestCompressionCharacter &&
           text[counted] <= tables->highestCompressionCharacter) {
        counted++;
        remaining--;
    }
    return counted;
}

/* The weight of the compression of `length` (2 or 3) characters at `text`,
   or NULL. */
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

/* The compression the character at `index` begins, if any: three characters
   then two (the lengths Windows 2000's tables have; Vista tries its longer
   ones first, which these tables never have). In a doubling locale, a next
   character with the same weight but for case makes Vista look the
   compression up one character on and key it twice ("ccs" as "cs" "cs").
   Returns how many source characters it took (0: none). */
static int AppendCompression(SORT_KEY_WORK *work, int index)
{
    const EXNLS_SORT_TABLES *tables = work->tables;
    const WCHAR *text = work->sourceStart + index;
    int counted = 0, length;

    for (length = 3; length >= 2; length--) {
        DWORD entries = length == 3 ? tables->threeCharacterCount : tables->twoCharacterCount;
        BOOL doubled = FALSE;
        const DWORD *found;
        if (entries == 0 || index + (length - 1) > work->sourceCount) continue;
        /* Vista counts once, for the longest length it reaches, and keeps it. */
        if (counted == 0) counted = CountCompressionCharacters(tables, text, work->sourceCount - index, length);
        if (counted < length) continue;
        if (tables->hasDoubleCompressions) {
            /* Vista's bound: index + length within the count (bit 18:
               strictly within). */
            BOOL fits = (work->flags & KEY_DOUBLING_REACHES_END) ? index + length < work->sourceCount
                                                                 : index + length <= work->sourceCount;
            doubled = fits && ((WeightOf(work, text[1]) ^ WeightOf(work, text[0])) & DOUBLING_IGNORED_CASE_BITS) == 0;
        }
        /* The doubled lookup reads one character beyond the compression; at
           the very end of a counted string Vista reads the character after
           the count -- memory that is not the caller's string. This port
           reads nothing there: such a compression is not found. */
        if (doubled && index + 1 + length > work->sourceCount) continue;
        found = FindCompression(tables, doubled ? text + 1 : text, length);
        if (found == NULL) continue;
        AppendElement(work, *found);
        if (!doubled) return length;
        AppendElement(work, *found);
        return length + 1;
    }
    return 0;
}

/*---------------------------------------------------------------------------
  Building the sections (MapSortKey's two loops: 77E3D9DE without
  compressions, 77E5EC49 with).
---------------------------------------------------------------------------*/
static void BuildSections(SORT_KEY_WORK *work)
{
    int index;
    for (index = 0; index < work->sourceCount; index++) {
        const WCHAR *position = work->sourceStart + index;
        DWORD weight = WeightOf(work, *position);
        BYTE script = EXNLS_WEIGHT_SCRIPT(weight);

        if (script > SM_LAST_SYMBOL) {
            if (work->tables->hasCompressions && (EXNLS_WEIGHT_CASE(weight) & COMPRESSION_MARKS)) {
                int taken = AppendCompression(work, index);
                if (taken > 0) {
                    index += taken - 1;
                    continue;
                }
            }
            AppendElement(work, weight);
            continue;
        }
        switch (script) {
        case SM_UNSORTABLE:                                                    break;
        case SM_NONSPACE_MARK:     AddCombiningMark(work, weight);             break;
        case SM_EXPANSION:         AppendExpansion(work, weight);              break;
        case SM_EASTASIA_SPECIAL:  AppendKanaOrMark(work, position, weight);   break;
        case SM_JAMO_SPECIAL:      AppendJamo(work, weight);                   break;
        case SM_EXTENSION_A:       AppendExtensionA(work, weight);             break;
        case SM_PUNCTUATION:
            if (work->stringSort) AppendSymbol(work, weight);
            else AppendSpecialWeight(work, weight);
            break;
        default:                   AppendSymbol(work, weight);                 break;   /* 7..12 */
        }
    }
}

/*---------------------------------------------------------------------------
  Writing the key (77E3DA7C), or measuring it (77E10624).
---------------------------------------------------------------------------*/
/* Appends `count` bytes at `*written`; FALSE when the key buffer could not
   also hold the byte that follows them (Vista's test: room > count). */
static BOOL FitsWithFollower(int written, int capacity, int count)
{
    return capacity - written > count;
}

static int WriteKey(const SORT_KEY_WORK *work, BYTE *key, int capacity)
{
    BOOL measuring = capacity == 0;
    int written = 0;
    const WORD *element;
    const BYTE *first, *last;
    DWORD row;

    /* 1. Unicode weights, script member first. */
    {
        int unicodeBytes = (int)((work->unicode - work->unicodeStart) * sizeof(WORD));
        if (!measuring && capacity < unicodeBytes + 1) return -1;
        for (element = work->unicodeStart; element < work->unicode; element++) {
            if (!measuring) {
                key[written] = (BYTE)(*element >> 8);
                key[written + 1] = (BYTE)*element;
            }
            written += 2;
        }
    }
    if (!measuring) key[written] = SECTION_SEPARATOR;
    written++;

    /* 2. Diacritics. */
    if (!(work->flags & KEY_NORM_IGNORENONSPACE)) {
        first = work->diacriticStart;
        last = work->diacritic - 1;
        if (work->tables->reverseDiacritics) {
            while (first <= last && *first <= NEUTRAL_WEIGHT) first++;
            if (!measuring) {
                if (!FitsWithFollower(written, capacity, (int)(last - first + 1))) return -1;
                for (; last >= first; last--) key[written++] = *last;
            } else {
                written += (int)(last - first + 1);
            }
        } else {
            while (last >= first && *last <= NEUTRAL_WEIGHT) last--;
            if (!measuring) {
                if (!FitsWithFollower(written, capacity, (int)(last - first + 1))) return -1;
                for (; first <= last; first++) key[written++] = *first;
            } else {
                written += (int)(last - first + 1);
            }
        }
    }
    if (!measuring) {
        if (written == capacity) return -1;
        key[written] = SECTION_SEPARATOR;
    }
    written++;

    /* 3. Case, unless both NORM_IGNORECASE and NORM_IGNOREWIDTH. */
    if ((work->flags & (KEY_NORM_IGNORECASE | KEY_NORM_IGNOREWIDTH)) != (KEY_NORM_IGNORECASE | KEY_NORM_IGNOREWIDTH)) {
        first = work->caseStart;
        last = work->caseWeight - 1;
        while (last >= first && *last <= NEUTRAL_WEIGHT) last--;
        if (!measuring) {
            if (!FitsWithFollower(written, capacity, (int)(last - first + 1))) return -1;
            for (; first <= last; first++) key[written++] = *first;
        } else {
            written += (int)(last - first + 1);
        }
    }
    if (!measuring) {
        if (written == capacity) return -1;
        key[written] = SECTION_SEPARATOR;
    }
    written++;

    /* 4. Kana's extra weights: four rows, each trimmed of its "nothing
       special" value and followed by its separator; under
       NORM_IGNORENONSPACE the first two rows are only their separators. */
    if (work->extra > work->extraStart) {
        DWORD rowLength = (DWORD)(work->extra - work->extraStart);
        row = 0;
        if (work->flags & KEY_NORM_IGNORENONSPACE) {
            if (!measuring) {
                if (!FitsWithFollower(written, capacity, 2)) return -1;
                key[written] = g_extraRowSeparator[0];
                key[written + 1] = g_extraRowSeparator[1];
            }
            written += 2;
            row = 2;
        }
        for (; row < 4; row++) {
            first = work->extraStart + row * work->stride;
            last = first + rowLength - 1;
            while (last >= first && *last == g_extraRowDrop[row]) last--;
            if (!measuring) {
                if (!FitsWithFollower(written, capacity, (int)(last - first + 1))) return -1;
                for (; first <= last; first++) key[written++] = *first;
                key[written] = g_extraRowSeparator[row];
            } else {
                written += (int)(last - first + 1);
            }
            written++;
        }
    }
    if (!measuring) {
        if (written == capacity) return -1;
        key[written] = SECTION_SEPARATOR;
    }
    written++;

    /* 5. Special weights, unless NORM_IGNORESYMBOLS: position, then the
       script member and the alphanumeric weight. */
    if (!(work->flags & KEY_NORM_IGNORESYMBOLS)) {
        int specialBytes = (int)(work->special - work->specialStart);
        if (!measuring) {
            const BYTE *entry;
            if (!FitsWithFollower(written, capacity, specialBytes)) return -1;
            for (entry = work->specialStart; entry < work->special; entry += 4) {
                key[written] = entry[0];
                key[written + 1] = entry[1];
                key[written + 2] = entry[3];
                key[written + 3] = entry[2];
                written += 4;
            }
        } else {
            written += specialBytes;
        }
    }
    if (!measuring) {
        if (written == capacity) return -1;
        key[written] = KEY_END;
    }
    written++;
    return written;
}

/*---------------------------------------------------------------------------
  The entry point: LCMapStringEx(LCMAP_SORTKEY) with LINGUISTIC_* flags,
  after exnls_linguistic.c checked the arguments and flags as
  LCMapStringWorker does.
---------------------------------------------------------------------------*/
/* The case mask the case flags call for (MapSortKey 77E3D8F8). */
static BYTE CaseMaskFor(DWORD flags)
{
    switch (flags & (KEY_NORM_IGNORECASE | KEY_NORM_IGNOREKANATYPE | KEY_NORM_IGNOREWIDTH)) {
    case KEY_NORM_IGNORECASE:                                                    return 0xE7;
    case KEY_NORM_IGNOREKANATYPE:                                                return 0xDF;
    case KEY_NORM_IGNOREKANATYPE | KEY_NORM_IGNORECASE:                          return 0xC7;
    case KEY_NORM_IGNOREWIDTH:                                                   return 0xFE;
    case KEY_NORM_IGNOREWIDTH | KEY_NORM_IGNORECASE:                             return 0xE6;
    case KEY_NORM_IGNOREWIDTH | KEY_NORM_IGNOREKANATYPE:                         return 0xDE;
    case KEY_NORM_IGNOREWIDTH | KEY_NORM_IGNOREKANATYPE | KEY_NORM_IGNORECASE:   return 0xC6;
    default:                                                                     return 0xFF;
    }
}

int ExNlsLinguisticSortKey(LCID locale, DWORD flags, LPCWSTR source, int sourceCount,
                           BYTE *sortKey, int sortKeyBytes)
{
    /* MapSortKey's own stack space for up to 0x40 characters. */
    WORD stackSpace[(STACK_KEY_CHARACTERS * WORK_BYTES_PER_CHARACTER) / sizeof(WORD)];
    LCID resolvedLocale = ExNlsResolveLocale(locale);
    const EXNLS_SORT_TABLES *tables = resolvedLocale != 0 ? ExNlsSortTables(resolvedLocale) : NULL;
    SORT_KEY_WORK work;
    BYTE *space;
    int written;

    if (tables == NULL) {                         /* Windows 2000 cannot sort in the locale */
        if (resolvedLocale == 0) SetLastError(ERROR_INVALID_PARAMETER_CODE);
        return 0;
    }
    /* LCMapStringWorker: a NUL-terminated source counts its NUL. */
    if (sourceCount < 0) sourceCount = (int)ExNlsWideLength(source) + 1;

    if (sourceCount <= STACK_KEY_CHARACTERS) {
        space = (BYTE *)stackSpace;
        work.stride = STACK_KEY_CHARACTERS * STRIDE_PER_CHARACTER;
    } else {
        if (sourceCount > LARGEST_KEYED_COUNT) {
            SetLastError(ERROR_INVALID_PARAMETER_CODE);
            return 0;
        }
        space = (BYTE *)HeapAlloc(GetProcessHeap(), WORK_HEAP_ZERO_MEMORY,
                                  (SIZE_T)sourceCount * WORK_BYTES_PER_CHARACTER);
        if (space == NULL) {
            SetLastError(ERROR_OUTOFMEMORY_CODE);
            return 0;
        }
        work.stride = (DWORD)sourceCount * STRIDE_PER_CHARACTER;
    }

    work.tables = tables;
    work.flags = flags;
    work.caseMask = CaseMaskFor(flags);
    work.ignoreSymbols = (flags & KEY_NORM_IGNORESYMBOLS) != 0;
    work.stringSort = (flags & KEY_SORT_STRINGSORT) != 0;
    work.linguisticCase = (flags & KEY_LINGUISTIC_IGNORECASE) != 0;
    work.linguisticDiacritic = (flags & KEY_LINGUISTIC_IGNOREDIACRITIC) != 0;
    work.korean = tables->koreanScriptOrder;
    work.sourceStart = source;
    work.sourceCount = sourceCount;
    /* The sections' layout (77E3D943): Unicode weights 4 WORDs per stride
       unit, diacritics and case one byte each, extra weights four rows,
       special weights four bytes. */
    work.unicodeStart = work.unicode = (WORD *)space;
    work.diacriticStart = work.diacritic = space + work.stride * 4 * sizeof(WORD);
    work.caseStart = work.caseWeight = work.diacriticStart + work.stride;
    work.extraStart = work.extra = work.caseStart + work.stride;
    work.specialStart = work.special = work.extraStart + work.stride * 4;

    BuildSections(&work);
    written = WriteKey(&work, sortKey, sortKeyBytes);
    if (space != (BYTE *)stackSpace) HeapFree(GetProcessHeap(), 0, space);
    if (written < 0) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER_CODE);
        return 0;
    }

    /* LCMAP_BYTEREV: each pair of bytes of the key swapped (77E60F48). */
    if ((flags & KEY_LCMAP_BYTEREV) && sortKeyBytes != 0) {
        int pair;
        for (pair = 0; pair < written / 2; pair++) {
            BYTE swapped = sortKey[pair * 2];
            sortKey[pair * 2] = sortKey[pair * 2 + 1];
            sortKey[pair * 2 + 1] = swapped;
        }
    }
    return written;
}
