/*===========================================================================
  exnls_linguistic.c -- the flags Windows Vista added to CompareStringEx and
                        LCMapStringEx, over Windows 2000's sorting.

  Windows Vista's CompareStringEx and LCMapStringEx accept three comparison
  flags no earlier Windows has:

    NORM_LINGUISTIC_CASING      0x08000000  "use the casing rules of the
                                            language": .NET Framework 4 passes
                                            it with every comparison, sort key
                                            and search it asks Windows for
                                            (CompareInfo.GetNativeCompareFlags);
    LINGUISTIC_IGNORECASE       0x00000010  ignore case where the script has
                                            case as a linguistic property;
    LINGUISTIC_IGNOREDIACRITIC  0x00000020  ignore diacritics where they are
                                            not letters of their own.

  Windows 2000's CompareStringW and LCMapStringW refuse all three with
  ERROR_INVALID_FLAGS. This module checks a request's flags exactly as Vista
  SP2 does (kernel32 6.0.6002.18005, read with Microsoft's symbols), then:

  * NORM_LINGUISTIC_CASING chooses Vista's locale: CompareStringEx (77E401D3)
    and LCMapStringEx (77E9FA3E) pass `flags & NORM_LINGUISTIC_CASING` (and
    LCMapStringEx also LCMAP_LINGUISTIC_CASING) to GetNamedLocaleHashNode,
    which picks a variant sort for the two Turkic languages whose casing
    differs (sort ID 9: Turkish and Azeri, whose "i" and "I" are not a case
    pair); neither LongCompareStringW (77E378AF) nor MapSortKey (77E3D85D)
    reads the flag again. Windows 2000 has no such variant -- its Turkish
    and Azeri sorts are the only ones it has for those languages -- so the
    request is sorted with the locale's own sort, as FindNLSString does
    (exnls_findnls.c), and the flag is removed before Windows 2000's routine
    sees it. For every other language Vista's variant is the locale's sort
    itself.
  * LINGUISTIC_IGNORECASE / LINGUISTIC_IGNOREDIACRITIC change the weights
    Windows sorts with, so Windows 2000's routines cannot serve them: a
    comparison with them is Vista's LongCompareStringW, ported over Windows
    2000's tables (exnls_compare.c), and a sort key Vista's MapSortKey,
    ported the same way (exnls_sortkey.c).
  * Every other request goes, unchanged, to the routine Windows 2000 has for
    it -- ExNls's entry points, which serve Windows XP's invariant locale and
    pass every other locale to Windows 2000's own CompareStringW and
    LCMapStringW -- so what Windows 2000 sorted before, it sorts the same
    way now.

  Vista's checks, in Vista's order:

    CompareStringEx          the locale and both strings (87, in
                             exnls_namedex.c), LOCALE_USE_CP_ACP dropped
                             (CompareStringWorker 77E39C52), then
                             LongCompareStringW's flags (77E378AF): any of
                             0xA7FCEFC8, NORM_IGNORECASE with
                             LINGUISTIC_IGNORECASE, or NORM_IGNORENONSPACE with
                             LINGUISTIC_IGNOREDIACRITIC is ERROR_INVALID_FLAGS.
                             A negative count is a NUL-terminated string
                             (CompareStringWorker gives LongCompareStringW -2).
    LCMapStringEx            LCMapStringWorker (77E3B42D): the arguments (87:
                             no source or a source count of 0, a negative
                             destination count, a destination missing for a
                             non-zero count, a mapping in place that is not a
                             pure case mapping), then the flags (1004): see
                             VistaMapFlagsAreValid below.
===========================================================================*/
#include "exnls_private.h"

/* Comparison and mapping flags (winnls.h). */
#define FLAG_NORM_IGNORECASE             0x00000001UL
#define FLAG_NORM_IGNORENONSPACE         0x00000002UL
#define FLAG_LINGUISTIC_IGNORECASE       0x00000010UL
#define FLAG_LINGUISTIC_IGNOREDIACRITIC  0x00000020UL
#define FLAG_LCMAP_LOWERCASE             0x00000100UL
#define FLAG_LCMAP_UPPERCASE             0x00000200UL
#define FLAG_LCMAP_SORTKEY               0x00000400UL
#define FLAG_LCMAP_HIRAGANA              0x00100000UL
#define FLAG_LCMAP_KATAKANA              0x00200000UL
#define FLAG_LCMAP_HALFWIDTH             0x00400000UL
#define FLAG_LCMAP_FULLWIDTH             0x00800000UL
#define FLAG_LCMAP_LINGUISTIC_CASING     0x01000000UL
#define FLAG_LCMAP_SIMPLIFIED_CHINESE    0x02000000UL
#define FLAG_LCMAP_TRADITIONAL_CHINESE   0x04000000UL
#define FLAG_NORM_LINGUISTIC_CASING      0x08000000UL

/* The two flags only Vista's own sorting code can serve. */
#define FLAGS_LINGUISTIC                 (FLAG_LINGUISTIC_IGNORECASE | FLAG_LINGUISTIC_IGNOREDIACRITIC)
/* A flag and its linguistic twin may not be given together. */
#define FLAGS_BOTH_CASE                  (FLAG_NORM_IGNORECASE | FLAG_LINGUISTIC_IGNORECASE)
#define FLAGS_BOTH_DIACRITIC             (FLAG_NORM_IGNORENONSPACE | FLAG_LINGUISTIC_IGNOREDIACRITIC)

/* LongCompareStringW (77E378AF): every flag it refuses. */
#define COMPARE_REFUSED_FLAGS            0xA7FCEFC8UL

/* LCMapStringWorker (77E3B42D). */
#define MAP_REFUSED_FLAGS                0xB008E0C8UL
/* The comparison flags a mapping may carry ... */
#define MAP_COMPARISON_FLAGS             0x08031037UL
/* ... never beside these mappings ... */
#define MAP_STRING_MAPPINGS              (FLAG_LCMAP_LOWERCASE | FLAG_LCMAP_UPPERCASE | FLAG_LCMAP_HIRAGANA | \
                                          FLAG_LCMAP_KATAKANA | FLAG_LCMAP_HALFWIDTH | FLAG_LCMAP_FULLWIDTH | \
                                          FLAG_LCMAP_SIMPLIFIED_CHINESE | FLAG_LCMAP_TRADITIONAL_CHINESE)
/* ... and, all but NORM_IGNORENONSPACE / NORM_IGNORESYMBOLS (which strip
   characters from a string), only with LCMAP_SORTKEY. */
#define MAP_SORT_KEY_ONLY_FLAGS          0x08031031UL
#define MAP_CASE_MAPPINGS                (FLAG_LCMAP_LOWERCASE | FLAG_LCMAP_UPPERCASE)
#define MAP_KANA_WIDTH_MAPPINGS          (FLAG_LCMAP_HIRAGANA | FLAG_LCMAP_KATAKANA | FLAG_LCMAP_HALFWIDTH | \
                                          FLAG_LCMAP_FULLWIDTH)

/* Vista's test for "two bits of `group` are set", with the bit below the
   lowest of them as `lowestBitMask` (LCMapStringWorker 77E3B4AB ..
   77E3B522): clearing the lowest set bit of `flags & ~(lowestBitMask - 1)
   & groupScope` leaves another bit of the group when two are set. Kept as
   Vista computes it, so that every combination is answered as Vista
   answers it. */
static BOOL MoreThanOneOf(DWORD flags, DWORD scopeMask, DWORD group)
{
    DWORD scoped = flags & scopeMask;
    return ((scoped - 1) & flags & group) != 0;
}

/* LongCompareStringW's flag checks (77E378AF). */
static BOOL VistaCompareFlagsAreValid(DWORD flags)
{
    if (flags & COMPARE_REFUSED_FLAGS) return FALSE;
    if (MoreThanOneOf(flags, 0xFFFFFFE2UL, FLAGS_BOTH_DIACRITIC)) return FALSE;
    if (MoreThanOneOf(flags, 0xFFFFFFF1UL, FLAGS_BOTH_CASE)) return FALSE;
    return TRUE;
}

/* LCMapStringWorker's flag checks (77E3B474 .. 77E3B53B), on the flags
   without LOCALE_USE_CP_ACP. */
static BOOL VistaMapFlagsAreValid(DWORD flags)
{
    if (flags & MAP_REFUSED_FLAGS) return FALSE;
    if (flags == 0) return FALSE;
    if ((flags & MAP_COMPARISON_FLAGS) && (flags & MAP_STRING_MAPPINGS)) return FALSE;
    if ((flags & MAP_SORT_KEY_ONLY_FLAGS) && !(flags & FLAG_LCMAP_SORTKEY)) return FALSE;
    /* One of lower case / upper case / sort key; kana, width and Chinese
       mappings never beside a sort key, nor two of a kind together. */
    if (MoreThanOneOf(flags, 0xFFFFFF00UL, 0x00000700UL)) return FALSE;
    if (MoreThanOneOf(flags, 0xFFF00400UL, 0x00300400UL)) return FALSE;
    if (MoreThanOneOf(flags, 0xFFC00400UL, 0x00C00400UL)) return FALSE;
    if (MoreThanOneOf(flags, 0xFE000400UL, 0x06000400UL)) return FALSE;
    if (MoreThanOneOf(flags, 0xFFFFFFE2UL, FLAGS_BOTH_DIACRITIC)) return FALSE;
    if (MoreThanOneOf(flags, 0xFFFFFFF1UL, FLAGS_BOTH_CASE)) return FALSE;
    if ((flags & FLAGS_LINGUISTIC) && !(flags & FLAG_LCMAP_SORTKEY)) return FALSE;
    if ((flags & FLAG_LCMAP_LINGUISTIC_CASING) && !(flags & MAP_CASE_MAPPINGS)) return FALSE;
    return TRUE;
}

/*---------------------------------------------------------------------------
  CompareStringEx, after its locale and string checks (exnls_namedex.c).
---------------------------------------------------------------------------*/
int ExNlsVistaCompareString(LCID locale, DWORD flags, LPCWSTR first, int firstCount,
                            LPCWSTR second, int secondCount)
{
    flags &= ~EXNLS_LOCALE_USE_CP_ACP;                   /* CompareStringWorker 77E39C6C */
    if (!VistaCompareFlagsAreValid(flags)) {
        SetLastError(EXNLS_ERROR_INVALID_FLAGS);
        return 0;
    }
    /* Any negative count is a NUL-terminated string to Vista; Windows
       2000's routines take -1 for that. */
    if (firstCount < 0) firstCount = -1;
    if (secondCount < 0) secondCount = -1;
    if (flags & FLAGS_LINGUISTIC)
        return ExNlsLinguisticCompareString(locale, flags, first, firstCount, second, secondCount);
    return ExNlsCompareStringW(locale, flags & ~FLAG_NORM_LINGUISTIC_CASING, first, firstCount, second, secondCount);
}

/*---------------------------------------------------------------------------
  LCMapStringEx, after its locale is found (exnls_namedex.c).
---------------------------------------------------------------------------*/
int ExNlsVistaMapString(LCID locale, DWORD flags, LPCWSTR source, int sourceCount,
                        LPWSTR destination, int destinationCount)
{
    /* LCMapStringWorker 77E3B435 .. 77E3B46E, then 77E2EC7F: the arguments,
       a mapping in place allowed for a pure case mapping only. */
    if (sourceCount == 0 || destinationCount < 0 || source == NULL ||
        (destinationCount != 0 && destination == NULL) ||
        (source == destination && (!(flags & MAP_CASE_MAPPINGS) || (flags & MAP_KANA_WIDTH_MAPPINGS)))) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    flags &= ~EXNLS_LOCALE_USE_CP_ACP;                   /* 77E3B474 */
    if (!VistaMapFlagsAreValid(flags)) {
        SetLastError(EXNLS_ERROR_INVALID_FLAGS);
        return 0;
    }
    if (sourceCount < 0) sourceCount = -1;
    if ((flags & FLAG_LCMAP_SORTKEY) && (flags & FLAGS_LINGUISTIC))
        return ExNlsLinguisticSortKey(locale, flags, source, sourceCount, (BYTE *)destination, destinationCount);
    return ExNlsLCMapStringW(locale, flags & ~FLAG_NORM_LINGUISTIC_CASING, source, sourceCount, destination,
                             destinationCount);
}
