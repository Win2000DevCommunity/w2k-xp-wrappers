/*===========================================================================
  exnls_sorttables.c -- Windows 2000's sorting weights, read where Windows
                        2000's own CompareStringW reads them.

  Windows Vista's FindNLSString (exnls_findnls.c) walks two strings weight by
  weight, so it needs what Windows 2000's sorting engine sorts with: every
  character's weight in the locale, the locale's compressions (two or three
  characters that sort as one: Spanish "ch", Hungarian "dzs", Thai clusters),
  whether it doubles them (Hungarian "ccs" sorts as "cscs") and the expansion
  table (one character that sorts as two: "ae" for U+00E6). Windows 2000
  keeps all of that in sections its csrss.exe creates under \NLS, and its
  kernel32 maps them read-only into every process (kernel32 5.0.2195, with
  Microsoft's symbols for SP4's 5.0.2195.6688):

    \NLS\NlsSectionSortkey   sortkey.nls: a DWORD header, then the default
                             weight of each of the 65536 UTF-16 code units
                             (GetDefaultSortkeyFileInfo 7C4E84E2 maps it and
                             keeps base + 4).
    \NLS\NlsSectionSortTbls  sorttbls.nls, read in this order
                             (GetDefaultSortTablesFileInfo 7C4E857D):
                               DWORD n, n LCIDs whose diacritics sort
                                        backwards (French);
                               DWORD n, n LCIDs that double compressions;
                               DWORD n, n { LCID, WCHAR file[14] }: the
                                        locales whose ideographs sort by an
                                        exception file (prc.nls, xjis.nls...);
                               DWORD n, n { WCHAR first, second }: expansions;
                               DWORD n, n { LCID, DWORD offset, WORD two,
                                        WORD three }: compression locales, the
                                        offset in WORDs from the end of this
                                        header to the locale's two-character
                                        entries { WCHAR[2], DWORD weight },
                                        followed by its three-character ones
                                        { WCHAR[3], WCHAR 0, DWORD weight };
                               then the language exceptions, which this module
                               does not need (see below), and last the
                               scripts with more than one script member:
                               WORD n, n { BYTE first, BYTE count }.
    \NLS\NlsSectionSortkeyLLLLLLLL
                             a locale with language exceptions or ideograph
                             weights of its own (German phone book 0x10407,
                             Japanese, Hungarian...): a copy of the default
                             table with those applied, which csrss creates the
                             first time a process sorts in that locale
                             (GetSortkeyFileInfo 7C4E8ABB, CopyExceptionInfo
                             7C53652A; the name ends in the LCID as eight
                             upper-case hexadecimal digits, GetNlsSectionName
                             7C4F1191). Its first WORD is 1 once the copy is
                             complete; the weights start 4 bytes in.

  So this module asks Windows 2000's own CompareStringW to sort once in the
  locale -- which makes kernel32 build the locale's sorting node, csrss
  create the locale's section if it has one, and that section stay mapped in
  this process -- and then maps the same sections: the weights FindNLSString
  reads are, byte for byte, the ones Windows 2000's CompareStringW reads in
  this process. A locale without a section of its own sorts with the default
  table, exactly as Windows 2000 does (including a Chinese, Japanese or Korean
  locale whose ideograph file is not installed: GetSortkeyFileInfo then falls
  back to the default table too). Compressions and doubling come from
  sorttbls.nls by exact LCID, as GetSortTablesFileInfo (7C4E8776) finds them.

  Windows Vista's sort keys and comparisons (exnls_sortkey.c, exnls_compare.c)
  need two things more, both as Windows 2000's kernel32 derives them:
    * whether the locale's diacritics weigh from the end of the string
      (French and its variants): the LCID is in sorttbls.nls's first list
      (GetSortTablesFileInfo 7C4E8776);
    * Korean's script order: Windows 2000 sorts Hangul before every other
      script in a Korean locale (0x0412 by its language, whatever the sort
      ID), by giving each script member a place in a 256-entry order that
      InitKoreanWeights (7C4F1248) builds from the multiple-weight table:
      members 1-13 keep their places, Hangul's first member (0x80) and the
      rest of its members (the table's entry for 0x80 says how many) come
      next, then every other member in order.

  Each locale's description is built once and kept for the life of the
  process (Windows 2000 keeps its sorting nodes the same way); concurrent
  first uses are resolved without a lock -- the descriptions are published
  with an interlocked exchange, and a thread that loses the race releases
  its own copy. Every offset read from a section is checked against the size
  of the mapped view, so a damaged table cannot make this module read outside
  it.
===========================================================================*/
#include "exnls_private.h"

__declspec(dllimport) LONG WINAPI InterlockedCompareExchange(LONG volatile *target, LONG exchange, LONG comparand);

/* Section access and mapping (winnt.h / ntdef.h). */
#define NLS_SECTION_QUERY         0x0001UL
#define NLS_SECTION_MAP_READ      0x0004UL
#define NLS_VIEW_SHARE            1UL          /* SECTION_INHERIT ViewShare  */
#define NLS_PAGE_READONLY         0x02UL
#define NLS_CURRENT_PROCESS       ((HANDLE)(ULONG_PTR)0xFFFFFFFFUL)   /* NtCurrentProcess() */
#define NLS_HEAP_ZERO_MEMORY      0x00000008UL                        /* HEAP_ZERO_MEMORY   */

/* sortkey.nls: a DWORD header before the 65536 weights. */
#define SORTKEY_HEADER_BYTES      4UL
#define SORTKEY_WEIGHT_COUNT      65536UL
#define SORTKEY_SECTION_BYTES     (SORTKEY_HEADER_BYTES + SORTKEY_WEIGHT_COUNT * sizeof(DWORD))

/* sorttbls.nls record sizes. */
#define IDEOGRAPH_LOCALE_BYTES    32UL         /* LCID + WCHAR file name[14] */
#define COMPRESSION_LOCALE_BYTES  12UL         /* LCID, offset, two, three    */
#define EXCEPTION_LOCALE_BYTES    12UL         /* LCID, offset, entries       */
#define EXCEPTION_ENTRY_BYTES     6UL          /* WCHAR, WORD weight, two BYTEs */
#define MULTIPLE_WEIGHT_BYTES     2UL          /* BYTE first member, BYTE count */

/* Korean's script order (InitKoreanWeights 7C4F1248). */
#define KOREAN_LANGUAGE           0x0412U
#define SCRIPT_MEMBER_COUNT       256U
#define LAST_SHARED_MEMBER        13U          /* 1..13 keep their places      */
#define HANGUL_FIRST_MEMBER       0x80U        /* its first member comes next  */

static const WCHAR g_defaultSortkeySectionName[] = L"\\NLS\\NlsSectionSortkey";
static const WCHAR g_sortTablesSectionName[]     = L"\\NLS\\NlsSectionSortTbls";
static const WCHAR g_hexadecimalDigits[]         = L"0123456789ABCDEF";

/* One compression locale's header entry in sorttbls.nls. */
typedef struct _SORTTBLS_COMPRESSION_LOCALE {
    DWORD locale;
    DWORD offsetInWords;       /* from the end of the compression header      */
    WORD  twoCharacterCount;
    WORD  threeCharacterCount;
} SORTTBLS_COMPRESSION_LOCALE;

/* What every locale shares: the default weights and sorttbls.nls, parsed. */
typedef struct _DEFAULT_SORT_TABLES {
    void                              *sortkeyView;          /* \NLS\NlsSectionSortkey (to unmap)    */
    void                              *sortTablesView;       /* \NLS\NlsSectionSortTbls (to unmap)   */
    const DWORD                       *weights;              /* the default weights                  */
    const DWORD                       *doubleCompressionLocales;
    DWORD                              doubleCompressionCount;
    const EXNLS_EXPANSION             *expansions;
    DWORD                              expansionCount;
    const SORTTBLS_COMPRESSION_LOCALE *compressionLocales;
    DWORD                              compressionLocaleCount;
    const WORD                        *compressionData;      /* where the entries' offsets count from */
    SIZE_T                             compressionDataWords; /* WORDs from there to the end of the view */
    const DWORD                       *reverseDiacriticLocales;
    DWORD                              reverseDiacriticCount;
    BYTE                               koreanScriptWeights[SCRIPT_MEMBER_COUNT];
} DEFAULT_SORT_TABLES;

/* A locale's description, kept for the life of the process. */
typedef struct _LOCALE_SORT_TABLES {
    struct _LOCALE_SORT_TABLES *next;
    void                       *localeSortkeyView;   /* the locale's own sortkey section, or NULL */
    EXNLS_SORT_TABLES           tables;
} LOCALE_SORT_TABLES;

static DEFAULT_SORT_TABLES * volatile g_defaultTables;
static LOCALE_SORT_TABLES * volatile g_localeTables;

/*---------------------------------------------------------------------------
  Sections.
---------------------------------------------------------------------------*/
/* Map the named section read-only, as Windows 2000's kernel32 maps it
   (OpenSection 7C4EA444 + MapSection: a shared, read-only view of the whole
   section). Returns the view and its size, or NULL. */
static void *MapNamedSection(const WCHAR *sectionName, DWORD access, SIZE_T *viewSize)
{
    const EXNLS_NTDLL_ROUTINES *ntdll = ExNlsNtdllRoutines();
    NLS_UNICODE_STRING name;
    NLS_OBJECT_ATTRIBUTES attributes;
    HANDLE section = NULL;
    void *view = NULL;
    NTSTATUS status;

    *viewSize = 0;
    if (ntdll->NtOpenSection == NULL || ntdll->NtMapViewOfSection == NULL || ntdll->NtClose == NULL)
        return NULL;
    ExNlsInitObjectAttributes(&attributes, &name, sectionName);
    if (ntdll->NtOpenSection(&section, access, &attributes) < 0) return NULL;
    status = ntdll->NtMapViewOfSection(section, NLS_CURRENT_PROCESS, &view, 0, 0, NULL, viewSize,
                                       NLS_VIEW_SHARE, 0, NLS_PAGE_READONLY);
    ntdll->NtClose(section);                 /* the view keeps the section alive */
    if (status < 0) {
        *viewSize = 0;
        return NULL;
    }
    return view;
}

static void UnmapView(void *view)
{
    const EXNLS_NTDLL_ROUTINES *ntdll = ExNlsNtdllRoutines();
    if (view != NULL && ntdll->NtUnmapViewOfSection != NULL)
        ntdll->NtUnmapViewOfSection(NLS_CURRENT_PROCESS, view);
}

/* Read the DWORD at `*offset` of a view of `size` bytes and advance past it;
   FALSE when it lies outside the view. */
static BOOL ReadViewDword(const BYTE *view, SIZE_T size, SIZE_T *offset, DWORD *value)
{
    if (*offset > size || size - *offset < sizeof(DWORD)) return FALSE;
    *value = *(const DWORD *)(view + *offset);
    *offset += sizeof(DWORD);
    return TRUE;
}

/* Skip `count` records of `recordBytes` at `*offset`; FALSE when they do not
   fit in the view. */
static BOOL SkipViewRecords(SIZE_T size, SIZE_T *offset, DWORD count, SIZE_T recordBytes)
{
    if (recordBytes != 0 && count > (size - *offset) / recordBytes) return FALSE;
    *offset += (SIZE_T)count * recordBytes;
    return TRUE;
}

/* The multiple-weight table, the last of sorttbls.nls, found as
   GetDefaultSortTablesFileInfo (7C4E857D) finds it: past the last
   compression locale's entries lie the language exceptions, and past the
   last exception locale's entries the table. `offset` is the end of the
   compression locales' headers. NULL (no table) when anything on the way
   does not fit the view. */
static const BYTE *FindMultipleWeights(const BYTE *view, SIZE_T size, SIZE_T offset,
                                       const DEFAULT_SORT_TABLES *tables, DWORD *entryCount)
{
    const SORTTBLS_COMPRESSION_LOCALE *lastCompression;
    const DWORD *lastException;
    SIZE_T exceptionsAt, exceptionDataAt, tableAt, words;
    DWORD exceptionCount;

    *entryCount = 0;
    if (tables->compressionLocaleCount == 0) return NULL;
    lastCompression = &tables->compressionLocales[tables->compressionLocaleCount - 1];
    words = (SIZE_T)lastCompression->offsetInWords +
            (SIZE_T)lastCompression->twoCharacterCount * (sizeof(EXNLS_COMPRESSION_2) / sizeof(WORD)) +
            (SIZE_T)lastCompression->threeCharacterCount * (sizeof(EXNLS_COMPRESSION_3) / sizeof(WORD));
    if (words > (size - offset) / sizeof(WORD)) return NULL;
    exceptionsAt = offset + words * sizeof(WORD);
    if (!ReadViewDword(view, size, &exceptionsAt, &exceptionCount) || exceptionCount == 0 ||
        exceptionCount > (size - exceptionsAt) / EXCEPTION_LOCALE_BYTES)
        return NULL;
    exceptionDataAt = exceptionsAt + (SIZE_T)exceptionCount * EXCEPTION_LOCALE_BYTES;
    lastException = (const DWORD *)(view + exceptionDataAt - EXCEPTION_LOCALE_BYTES);
    /* lastException[1]: offset in WORDs, [2]: its number of entries. */
    if (lastException[1] > (size - exceptionDataAt) / sizeof(WORD)) return NULL;
    tableAt = exceptionDataAt + (SIZE_T)lastException[1] * sizeof(WORD);
    if (lastException[2] > (size - tableAt) / EXCEPTION_ENTRY_BYTES) return NULL;
    tableAt += (SIZE_T)lastException[2] * EXCEPTION_ENTRY_BYTES;
    if (size - tableAt < sizeof(WORD)) return NULL;
    *entryCount = *(const WORD *)(view + tableAt);
    tableAt += sizeof(WORD);
    if (*entryCount > (size - tableAt) / MULTIPLE_WEIGHT_BYTES) {
        *entryCount = 0;
        return NULL;
    }
    return view + tableAt;
}

/* Korean's script order, as InitKoreanWeights (7C4F1248) builds it: members
   1..13 (punctuation, symbols, digits) keep their places; Hangul's members
   come next, its first (0x80) and then as many more as the multiple-weight
   table gives it; every other member follows in order. Without that table
   (a damaged sorttbls.nls) Hangul's first member alone moves up. */
static void BuildKoreanScriptWeights(const BYTE *view, SIZE_T size, SIZE_T offset, DEFAULT_SORT_TABLES *tables)
{
    BYTE *order = tables->koreanScriptWeights;
    BYTE nextPlace = LAST_SHARED_MEMBER + 2;           /* 14 goes to Hangul's first member */
    DWORD member, entryCount, entry;
    const BYTE *multipleWeights = FindMultipleWeights(view, size, offset, tables, &entryCount);

    for (member = 0; member < SCRIPT_MEMBER_COUNT; member++) order[member] = 0;
    for (member = 1; member <= LAST_SHARED_MEMBER; member++) order[member] = (BYTE)member;
    order[HANGUL_FIRST_MEMBER] = LAST_SHARED_MEMBER + 1;
    for (entry = 0; entry < entryCount; entry++) {
        BYTE first = multipleWeights[entry * MULTIPLE_WEIGHT_BYTES];
        BYTE count = multipleWeights[entry * MULTIPLE_WEIGHT_BYTES + 1];
        if (first != HANGUL_FIRST_MEMBER) continue;
        for (member = 1; member < count && HANGUL_FIRST_MEMBER + member < SCRIPT_MEMBER_COUNT; member++)
            order[HANGUL_FIRST_MEMBER + member] = nextPlace++;
        break;
    }
    for (member = LAST_SHARED_MEMBER + 1; member < SCRIPT_MEMBER_COUNT; member++)
        if (order[member] == 0) order[member] = nextPlace++;
}

/* Parse sorttbls.nls, as GetDefaultSortTablesFileInfo walks it. FALSE when
   the view is too short for what it announces. */
static BOOL ParseSortTables(const BYTE *view, SIZE_T size, DEFAULT_SORT_TABLES *tables)
{
    SIZE_T offset = 0;
    DWORD count;

    /* Locales whose diacritics weigh from the end (French). */
    if (!ReadViewDword(view, size, &offset, &count)) return FALSE;
    tables->reverseDiacriticLocales = (const DWORD *)(view + offset);
    tables->reverseDiacriticCount = count;
    if (!SkipViewRecords(size, &offset, count, sizeof(DWORD))) return FALSE;
    /* Locales that double compressions. */
    if (!ReadViewDword(view, size, &offset, &count)) return FALSE;
    tables->doubleCompressionLocales = (const DWORD *)(view + offset);
    tables->doubleCompressionCount = count;
    if (!SkipViewRecords(size, &offset, count, sizeof(DWORD))) return FALSE;
    /* Locales with an ideograph exception file: already in their own sortkey section. */
    if (!ReadViewDword(view, size, &offset, &count) || !SkipViewRecords(size, &offset, count, IDEOGRAPH_LOCALE_BYTES))
        return FALSE;
    /* Expansions. */
    if (!ReadViewDword(view, size, &offset, &count)) return FALSE;
    tables->expansions = (const EXNLS_EXPANSION *)(view + offset);
    tables->expansionCount = count;
    if (!SkipViewRecords(size, &offset, count, sizeof(EXNLS_EXPANSION))) return FALSE;
    /* Compression locales, then their entries. */
    if (!ReadViewDword(view, size, &offset, &count)) return FALSE;
    tables->compressionLocales = (const SORTTBLS_COMPRESSION_LOCALE *)(view + offset);
    tables->compressionLocaleCount = count;
    if (!SkipViewRecords(size, &offset, count, COMPRESSION_LOCALE_BYTES)) return FALSE;
    tables->compressionData = (const WORD *)(view + offset);
    tables->compressionDataWords = (size - offset) / sizeof(WORD);
    BuildKoreanScriptWeights(view, size, offset, tables);
    return TRUE;
}

/* The default weights and sort tables, mapped once per process. */
static const DEFAULT_SORT_TABLES *DefaultSortTables(void)
{
    DEFAULT_SORT_TABLES *tables = g_defaultTables;
    SIZE_T sortkeySize = 0, sortTablesSize = 0;

    if (tables != NULL) return tables;
    tables = (DEFAULT_SORT_TABLES *)HeapAlloc(GetProcessHeap(), NLS_HEAP_ZERO_MEMORY, sizeof(*tables));
    if (tables == NULL) return NULL;
    tables->sortkeyView = MapNamedSection(g_defaultSortkeySectionName, NLS_SECTION_QUERY | NLS_SECTION_MAP_READ,
                                          &sortkeySize);
    tables->sortTablesView = MapNamedSection(g_sortTablesSectionName, NLS_SECTION_MAP_READ, &sortTablesSize);
    if (tables->sortkeyView == NULL || sortkeySize < SORTKEY_SECTION_BYTES ||
        tables->sortTablesView == NULL ||
        !ParseSortTables((const BYTE *)tables->sortTablesView, sortTablesSize, tables)) {
        UnmapView(tables->sortkeyView);
        UnmapView(tables->sortTablesView);
        HeapFree(GetProcessHeap(), 0, tables);
        return NULL;
    }
    tables->weights = (const DWORD *)((const BYTE *)tables->sortkeyView + SORTKEY_HEADER_BYTES);

    /* Publish; a thread that got there first keeps its copy. */
    if (InterlockedCompareExchange((LONG volatile *)&g_defaultTables, (LONG)tables, 0) != 0) {
        UnmapView(tables->sortkeyView);
        UnmapView(tables->sortTablesView);
        HeapFree(GetProcessHeap(), 0, tables);
    }
    return g_defaultTables;
}

/*---------------------------------------------------------------------------
  One locale.
---------------------------------------------------------------------------*/
/* "\NLS\NlsSectionSortkey" followed by the LCID as eight upper-case
   hexadecimal digits (GetNlsSectionName(locale, 16, 8, ...)). */
static void LocaleSortkeySectionName(LCID locale, WCHAR *name)
{
    int length = 0, digit;
    while (g_defaultSortkeySectionName[length] != 0) {
        name[length] = g_defaultSortkeySectionName[length];
        length++;
    }
    for (digit = 7; digit >= 0; digit--)
        name[length++] = g_hexadecimalDigits[(locale >> (digit * 4)) & 0xF];
    name[length] = 0;
}

/* The locale's compressions, found by exact LCID as GetSortTablesFileInfo
   finds them; the entries must lie inside the view. */
static void FindCompressions(const DEFAULT_SORT_TABLES *defaults, LCID locale, EXNLS_SORT_TABLES *tables)
{
    DWORD entry, i;

    for (entry = 0; entry < defaults->compressionLocaleCount; entry++) {
        const SORTTBLS_COMPRESSION_LOCALE *header = &defaults->compressionLocales[entry];
        SIZE_T neededWords;
        if (header->locale != locale) continue;
        neededWords = (SIZE_T)header->offsetInWords +
                      (SIZE_T)header->twoCharacterCount * (sizeof(EXNLS_COMPRESSION_2) / sizeof(WORD)) +
                      (SIZE_T)header->threeCharacterCount * (sizeof(EXNLS_COMPRESSION_3) / sizeof(WORD));
        if (header->offsetInWords > defaults->compressionDataWords || neededWords > defaults->compressionDataWords)
            return;                                  /* a damaged table: no compressions */
        tables->twoCharacterCompressions =
            (const EXNLS_COMPRESSION_2 *)(defaults->compressionData + header->offsetInWords);
        tables->twoCharacterCount = header->twoCharacterCount;
        tables->threeCharacterCompressions =
            (const EXNLS_COMPRESSION_3 *)(tables->twoCharacterCompressions + header->twoCharacterCount);
        tables->threeCharacterCount = header->threeCharacterCount;
        tables->hasCompressions = TRUE;
        break;
    }
    if (!tables->hasCompressions) return;

    /* Doubling applies to a compression locale only (GetSortTablesFileInfo
       looks for it after finding the compressions). */
    for (i = 0; i < defaults->doubleCompressionCount; i++) {
        if (defaults->doubleCompressionLocales[i] == locale) {
            tables->hasDoubleCompressions = TRUE;
            break;
        }
    }

    /* The range of every character any compression contains: Vista's engine
       counts how many of the next characters lie in it before it looks a
       compression up (NlsCountOfWCharsWithinRange). */
    tables->lowestCompressionCharacter = 0xFFFF;
    tables->highestCompressionCharacter = 0;
    for (i = 0; i < tables->twoCharacterCount; i++) {
        int c;
        for (c = 0; c < 2; c++) {
            WCHAR character = tables->twoCharacterCompressions[i].characters[c];
            if (character < tables->lowestCompressionCharacter) tables->lowestCompressionCharacter = character;
            if (character > tables->highestCompressionCharacter) tables->highestCompressionCharacter = character;
        }
    }
    for (i = 0; i < tables->threeCharacterCount; i++) {
        int c;
        for (c = 0; c < 3; c++) {
            WCHAR character = tables->threeCharacterCompressions[i].characters[c];
            if (character < tables->lowestCompressionCharacter) tables->lowestCompressionCharacter = character;
            if (character > tables->highestCompressionCharacter) tables->highestCompressionCharacter = character;
        }
    }
}

/* French and its variants: the LCID in sorttbls.nls's first list, by exact
   LCID (GetSortTablesFileInfo 7C4E8776). */
static BOOL IsReverseDiacriticLocale(const DEFAULT_SORT_TABLES *defaults, LCID locale)
{
    DWORD i;
    for (i = 0; i < defaults->reverseDiacriticCount; i++)
        if (defaults->reverseDiacriticLocales[i] == locale) return TRUE;
    return FALSE;
}

static const EXNLS_SORT_TABLES *FindPublishedTables(LOCALE_SORT_TABLES *list, LCID locale)
{
    for (; list != NULL; list = list->next)
        if (list->tables.locale == locale) return &list->tables;
    return NULL;
}

const EXNLS_SORT_TABLES *ExNlsSortTables(LCID locale)
{
    typedef int (WINAPI *PFN_CompareStringW)(LCID, DWORD, LPCWSTR, int, LPCWSTR, int);
    static const WCHAR primingText[] = { 'a', 0 };
    const DEFAULT_SORT_TABLES *defaults;
    const EXNLS_SORT_TABLES *published;
    LOCALE_SORT_TABLES *created, *head;
    PFN_CompareStringW compare;
    LCID sortLocale = locale == EXNLS_LOCALE_INVARIANT ? EXNLS_LOCALE_DEFAULT_SORT : locale;
    WCHAR sectionName[sizeof(g_defaultSortkeySectionName) / sizeof(WCHAR) + 8];
    SIZE_T viewSize = 0;

    published = FindPublishedTables(g_localeTables, sortLocale);
    if (published != NULL) return published;

    /* Windows 2000's own CompareStringW builds the locale's sorting node:
       after it, the locale's sortkey section (if it has one) exists and stays
       mapped in this process. A locale it cannot sort in is refused here. */
    compare = (PFN_CompareStringW)ExNlsNative(ExNlsNativeCompareStringW);
    if (compare == NULL) return NULL;
    if (compare(sortLocale, 0, primingText, 1, primingText, 1) == 0) return NULL;

    defaults = DefaultSortTables();
    if (defaults == NULL) {
        SetLastError(EXNLS_ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }
    created = (LOCALE_SORT_TABLES *)HeapAlloc(GetProcessHeap(), NLS_HEAP_ZERO_MEMORY, sizeof(*created));
    if (created == NULL) {
        SetLastError(EXNLS_ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }
    created->tables.locale = sortLocale;
    created->tables.expansions = defaults->expansions;
    created->tables.expansionCount = defaults->expansionCount;

    LocaleSortkeySectionName(sortLocale, sectionName);
    created->localeSortkeyView = MapNamedSection(sectionName, NLS_SECTION_MAP_READ, &viewSize);
    if (created->localeSortkeyView != NULL &&
        (viewSize < SORTKEY_SECTION_BYTES || *(const WORD *)created->localeSortkeyView == 0)) {
        /* Not a complete copy (its builder has not finished, which the
           priming call has already waited for, or not a sortkey section at
           all): Windows 2000 would not sort with it either. */
        UnmapView(created->localeSortkeyView);
        created->localeSortkeyView = NULL;
    }
    created->tables.weights = created->localeSortkeyView != NULL
                              ? (const DWORD *)((const BYTE *)created->localeSortkeyView + SORTKEY_HEADER_BYTES)
                              : defaults->weights;
    FindCompressions(defaults, sortLocale, &created->tables);
    created->tables.reverseDiacritics = IsReverseDiacriticLocale(defaults, sortLocale);
    created->tables.koreanScriptOrder = (sortLocale & 0xFFFF) == KOREAN_LANGUAGE;
    created->tables.koreanScriptWeights = defaults->koreanScriptWeights;

    /* Publish at the head of the list; if another thread published this
       locale meanwhile, keep its description and release ours. */
    for (;;) {
        head = g_localeTables;
        published = FindPublishedTables(head, sortLocale);
        if (published != NULL) {
            UnmapView(created->localeSortkeyView);
            HeapFree(GetProcessHeap(), 0, created);
            return published;
        }
        created->next = head;
        if (InterlockedCompareExchange((LONG volatile *)&g_localeTables, (LONG)created, (LONG)head) == (LONG)head)
            return &created->tables;
    }
}

void ExNlsReleaseSortTables(void)
{
    LOCALE_SORT_TABLES *entry = g_localeTables, *next;
    DEFAULT_SORT_TABLES *defaults = g_defaultTables;

    g_localeTables = NULL;
    g_defaultTables = NULL;
    for (; entry != NULL; entry = next) {
        next = entry->next;
        UnmapView(entry->localeSortkeyView);
        HeapFree(GetProcessHeap(), 0, entry);
    }
    if (defaults != NULL) {
        UnmapView(defaults->sortkeyView);
        UnmapView(defaults->sortTablesView);
        HeapFree(GetProcessHeap(), 0, defaults);
    }
}
