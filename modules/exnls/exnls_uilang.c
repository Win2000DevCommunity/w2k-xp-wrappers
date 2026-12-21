/*===========================================================================
  exnls_uilang.c -- Windows Vista's preferred user interface languages on
                    Windows 2000: GetUserPreferredUILanguages,
                    GetSystemPreferredUILanguages,
                    GetThreadPreferredUILanguages and
                    SetThreadPreferredUILanguages.

  WHY
  A program built for Vista asks these functions which languages to show its
  user interface in (Qt's QLocale::uiLanguages, Gecko's OSPreferences, the
  resource loaders of many applications), and sets its own per-thread list.

  HOW (the foundation is Windows 2000's MUI)
  Windows Vista's kernel32 checks the flags and calls ntdll's
  RtlGet/SetXxxPreferredUILanguages (kernel32 77E47A65, 77EA26BA, 77DFD9AD,
  77E0A404; ntdll 77F3E21F, 77F6ED7C, 77EFAABD, 77F04A58), which build
  language lists from the MUI registry information the kernel hands out and
  write them as a multi-string (LdrpConvertLangFallbackListToMultiSz
  77EFAD3D). Windows 2000 has the same three sources of a user interface
  language, through its own MUI: the language of the installation
  (GetSystemDefaultUILanguage -- NtQueryInstallUILanguage) and the user's
  (GetUserDefaultUILanguage -- the user's MUI choice, NtQueryDefaultUILanguage).
  So, as Vista builds them:
    * the system's list is the installation's language;
    * the user's list is the user's language;
    * a thread's own list is what SetThreadPreferredUILanguages gave it (up to
      five languages, any locale this machine serves, installed or not, as
      Vista accepts them), kept per thread in a TLS slot and freed when the
      thread ends;
    * GetThreadPreferredUILanguages merges thread, user and system lists
      without repeats and, as Vista's RtlpAddNeutralToMergedList does, follows
      a language with its neutral parent ("en-US", "en") -- every language
      with MUI_MERGE_SYSTEM_FALLBACK, otherwise the system's language only;
      MUI_THREAD_LANGUAGES gives the thread's own list alone;
    * a language is written by name ("en-US", MUI_LANGUAGE_NAME, the
      default) or as four upper-case hexadecimal digits ("0409",
      MUI_LANGUAGE_ID), the list ends with an extra NUL (an empty list is two
      NULs), its size in WCHARs is always returned, and a buffer too small is
      ERROR_INSUFFICIENT_BUFFER -- Vista's rules;
    * the console filters of SetThreadPreferredUILanguages
      (MUI_CONSOLE_FILTER, MUI_COMPLEX_SCRIPT_FILTER; MUI_RESET_FILTERS)
      replace in the user and system lists a language a console cannot show by
      the language Vista names for its console (LOCALE_SCONSOLEFALLBACKNAME).
===========================================================================*/
#include "exnls_private.h"

__declspec(dllimport) DWORD  WINAPI TlsAlloc(void);
__declspec(dllimport) LPVOID WINAPI TlsGetValue(DWORD);
__declspec(dllimport) BOOL   WINAPI TlsSetValue(DWORD, LPVOID);
__declspec(dllimport) BOOL   WINAPI TlsFree(DWORD);

/* The MUI flags (winnls.h). */
#define MUI_RESET_FILTERS_          0x0001UL
#define MUI_LANGUAGE_ID_            0x0004UL
#define MUI_LANGUAGE_NAME_          0x0008UL
#define MUI_MERGE_SYSTEM_FALLBACK_  0x0010UL
#define MUI_MERGE_USER_FALLBACK_    0x0020UL
#define MUI_THREAD_LANGUAGES_       0x0040UL
#define MUI_CONSOLE_FILTER_         0x0100UL
#define MUI_COMPLEX_SCRIPT_FILTER_  0x0200UL
#define MUI_MACHINE_LANGUAGE_SETTINGS_ 0x0400UL

/* Vista's limits: five thread languages; lists of 25 (24 for a thread). */
#define EXNLS_THREAD_LANGUAGE_LIMIT  5
#define EXNLS_LIST_LIMIT_USER        25
#define EXNLS_LIST_LIMIT_THREAD      24
#define EXNLS_MERGED_CAPACITY        64

#define EXNLS_ERROR_GEN_FAILURE      31UL    /* STATUS_UNSUCCESSFUL                      */
#define EXNLS_ERROR_NOT_SUPPORTED    50UL    /* STATUS_NOT_SUPPORTED                     */

#define TLS_OUT_OF_INDEXES_          0xFFFFFFFFUL

/* A thread's own state: its preferred languages and its console filters. */
typedef struct _EXNLS_THREAD_UI_LANGUAGES {
    int   count;
    WORD  languages[EXNLS_THREAD_LANGUAGE_LIMIT];
    DWORD filters;                      /* MUI_CONSOLE_FILTER / MUI_COMPLEX_SCRIPT_FILTER */
} EXNLS_THREAD_UI_LANGUAGES;

static DWORD g_threadLanguagesSlot = TLS_OUT_OF_INDEXES_;

/*---------------------------------------------------------------------------
  Process and thread life (DllEntry, exnls.c).
---------------------------------------------------------------------------*/
void ExNlsUiLanguagesProcessAttach(void)
{
    g_threadLanguagesSlot = TlsAlloc();
}

void ExNlsUiLanguagesThreadDetach(void)
{
    EXNLS_THREAD_UI_LANGUAGES *state;
    if (g_threadLanguagesSlot == TLS_OUT_OF_INDEXES_) return;
    state = (EXNLS_THREAD_UI_LANGUAGES *)TlsGetValue(g_threadLanguagesSlot);
    if (state != NULL) {
        TlsSetValue(g_threadLanguagesSlot, NULL);
        HeapFree(GetProcessHeap(), 0, state);
    }
}

void ExNlsUiLanguagesProcessDetach(void)
{
    if (g_threadLanguagesSlot != TLS_OUT_OF_INDEXES_) TlsFree(g_threadLanguagesSlot);
    g_threadLanguagesSlot = TLS_OUT_OF_INDEXES_;
}

/* The calling thread's state; created on demand when `create`. */
static EXNLS_THREAD_UI_LANGUAGES *ThreadState(BOOL create)
{
    EXNLS_THREAD_UI_LANGUAGES *state;
    if (g_threadLanguagesSlot == TLS_OUT_OF_INDEXES_) return NULL;
    state = (EXNLS_THREAD_UI_LANGUAGES *)TlsGetValue(g_threadLanguagesSlot);
    if (state == NULL && create) {
        state = (EXNLS_THREAD_UI_LANGUAGES *)HeapAlloc(GetProcessHeap(), 0, sizeof(*state));
        if (state != NULL) {
            state->count = 0;
            state->filters = 0;
            if (!TlsSetValue(g_threadLanguagesSlot, state)) {
                HeapFree(GetProcessHeap(), 0, state);
                state = NULL;
            }
        }
    }
    return state;
}

/*---------------------------------------------------------------------------
  Language lists. An entry is a LANGID, or a neutral language's name.
---------------------------------------------------------------------------*/
typedef struct _EXNLS_LANGUAGE_ENTRY {
    WORD         languageId;
    const WCHAR *name;                  /* the name written; NULL: none (an ID only) */
} EXNLS_LANGUAGE_ENTRY;

typedef struct _EXNLS_LANGUAGE_LIST {
    int                  count;
    EXNLS_LANGUAGE_ENTRY entries[EXNLS_MERGED_CAPACITY];
} EXNLS_LANGUAGE_LIST;

/* The Vista locale record of a language (as LCID, default sort), or NULL. */
static const EXNLS_VISTA_LOCALE *LocaleOfLanguage(WORD languageId)
{
    LCID resolved = ExNlsResolveLocale((LCID)languageId);
    return resolved != 0 ? ExNlsVistaLocaleByLcid(resolved) : NULL;
}

static BOOL ListHasLanguage(const EXNLS_LANGUAGE_LIST *list, WORD languageId, const WCHAR *name)
{
    int i;
    for (i = 0; i < list->count; i++) {
        if (list->entries[i].languageId == languageId && list->entries[i].name == name) return TRUE;
    }
    return FALSE;
}

/* Append a language unless it is there already (Vista writes none twice). */
static void AppendLanguage(EXNLS_LANGUAGE_LIST *list, WORD languageId, const WCHAR *name)
{
    if (languageId == 0 || ListHasLanguage(list, languageId, name) || list->count >= EXNLS_MERGED_CAPACITY)
        return;
    list->entries[list->count].languageId = languageId;
    list->entries[list->count].name = name;
    list->count++;
}

/* A specific language: its Vista name (NULL when it has none). */
static void AppendSpecificLanguage(EXNLS_LANGUAGE_LIST *list, WORD languageId)
{
    const EXNLS_VISTA_LOCALE *entry = LocaleOfLanguage(languageId);
    AppendLanguage(list, languageId, entry != NULL ? ExNlsVistaString(entry->name) : NULL);
}

/* The language a console shows instead of this one under Vista's console
   filters (LOCALE_SCONSOLEFALLBACKNAME: "en" for Arabic, itself for a
   language a console can show). */
static WORD ConsoleLanguage(WORD languageId, const WCHAR **name)
{
    const EXNLS_VISTA_LOCALE *entry = LocaleOfLanguage(languageId);
    const WCHAR *fallback;
    LCID fallbackLocale;
    *name = entry != NULL ? ExNlsVistaString(entry->name) : NULL;
    if (entry == NULL) return languageId;
    fallback = ExNlsVistaString(g_exNlsVistaRecords[entry->record].text[EXNLS_VISTA_CONSOLEFALLBACKNAME]);
    if (fallback[0] == 0) return languageId;
    fallbackLocale = ExNlsLocaleFromName(fallback);
    if (fallbackLocale != 0) {
        *name = ExNlsVistaString(ExNlsVistaLocaleByLcid(fallbackLocale)->name);
        return (WORD)fallbackLocale;
    } else {
        /* A neutral language ("en"): its LANGID from Vista's neutral table. */
        int i;
        for (i = 0; i < g_exNlsVistaNeutralCount; i++) {
            const WCHAR *neutralName = ExNlsVistaString(g_exNlsVistaNeutrals[i].name);
            int c;
            for (c = 0; neutralName[c] != 0 && neutralName[c] == fallback[c]; c++) { }
            if (neutralName[c] == 0 && fallback[c] == 0) {
                *name = neutralName;
                return g_exNlsVistaNeutrals[i].langId;
            }
        }
    }
    return languageId;
}

/* A user or system language, through the thread's console filters. */
static void AppendFilteredLanguage(EXNLS_LANGUAGE_LIST *list, WORD languageId, DWORD filters)
{
    if (filters & (MUI_CONSOLE_FILTER_ | MUI_COMPLEX_SCRIPT_FILTER_)) {
        const WCHAR *name;
        WORD shown = ConsoleLanguage(languageId, &name);
        AppendLanguage(list, shown, name);
    } else {
        AppendSpecificLanguage(list, languageId);
    }
}

/* The neutral parent of a language ("en" for "en-US"), Vista's
   RtlGetNeutralFallback: LOCALE_SPARENT, with its LANGID from the neutral
   table. FALSE when it has none. */
static BOOL NeutralOf(WORD languageId, WORD *neutralId, const WCHAR **neutralName)
{
    const EXNLS_VISTA_LOCALE *entry = LocaleOfLanguage(languageId);
    const WCHAR *parent;
    int i;
    if (entry == NULL) return FALSE;
    parent = ExNlsVistaString(g_exNlsVistaRecords[entry->record].text[EXNLS_VISTA_PARENT]);
    if (parent[0] == 0) return FALSE;
    for (i = 0; i < g_exNlsVistaNeutralCount; i++) {
        const WCHAR *name = ExNlsVistaString(g_exNlsVistaNeutrals[i].name);
        int c;
        for (c = 0; name[c] != 0 && name[c] == parent[c]; c++) { }
        if (name[c] == 0 && parent[c] == 0) {
            *neutralId = g_exNlsVistaNeutrals[i].langId;
            *neutralName = name;
            return TRUE;
        }
    }
    return FALSE;
}

/*---------------------------------------------------------------------------
  Writing a list: LdrpConvertLangFallbackListToMultiSz's rules.
---------------------------------------------------------------------------*/
/* Write the list as a multi-string of names or of IDs, at most `limit`
   languages. *size is always the WCHARs the whole list takes; a buffer of
   fewer is ERROR_INSUFFICIENT_BUFFER (what fits is written). */
static BOOL WriteLanguageList(const EXNLS_LANGUAGE_LIST *list, DWORD flags, int limit, PULONG numberOfLanguages,
                              LPWSTR buffer, PULONG size)
{
    static const char hexDigits[] = "0123456789ABCDEF";
    ULONG capacity = *size, position = 0;
    int written = 0, i;
    BOOL overflow = FALSE;

    for (i = 0; i < list->count && written < limit; i++) {
        WCHAR text[EXNLS_LOCALE_NAME_MAX_LENGTH];
        int length = 0, c;
        if (flags & MUI_LANGUAGE_ID_) {
            WORD id = list->entries[i].languageId;
            for (c = 0; c < 4; c++) text[c] = (WCHAR)hexDigits[(id >> (12 - 4 * c)) & 0xF];
            length = 4;
        } else {
            const WCHAR *name = list->entries[i].name;
            if (name == NULL) continue;                         /* a language Vista cannot name */
            for (length = 0; name[length] != 0 && length < EXNLS_LOCALE_NAME_MAX_LENGTH - 1; length++)
                text[length] = name[length];
        }
        if (buffer != NULL) {
            if (position + (ULONG)length + 1 < capacity) {
                for (c = 0; c < length; c++) buffer[position + c] = text[c];
                buffer[position + length] = 0;
            } else {
                overflow = TRUE;
            }
        }
        position += (ULONG)length + 1;
        written++;
    }
    /* The list's terminator; an empty list is two NULs. */
    if (buffer != NULL) { if (position < capacity) buffer[position] = 0; else overflow = TRUE; }
    position++;
    if (written == 0) {
        if (buffer != NULL) { if (position < capacity) buffer[position] = 0; else overflow = TRUE; }
        position++;
    }
    *size = position;
    *numberOfLanguages = (ULONG)written;
    if (overflow) {
        /* Vista leaves an empty list behind a failure (RtlGet*PreferredUILanguages'
           exit clears the first two WCHARs of the caller's buffer). */
        if (capacity >= 1) buffer[0] = 0;
        if (capacity >= 2) buffer[1] = 0;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    return TRUE;
}

/* The checks the Get functions share: a size pointer, a buffer when a size
   is given, one format. Returns the flags with the format settled, or
   0xFFFFFFFF with ERROR_INVALID_PARAMETER. */
static DWORD CheckGetArguments(DWORD flags, PULONG numberOfLanguages, LPWSTR buffer, PULONG size)
{
    if (size == NULL || numberOfLanguages == NULL || (*size != 0 && buffer == NULL) ||
        ((flags & MUI_LANGUAGE_ID_) && (flags & MUI_LANGUAGE_NAME_))) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0xFFFFFFFFUL;
    }
    if (!(flags & (MUI_LANGUAGE_ID_ | MUI_LANGUAGE_NAME_))) flags |= MUI_LANGUAGE_NAME_;
    return flags;
}

/*---------------------------------------------------------------------------
  The exports.
---------------------------------------------------------------------------*/
BOOL WINAPI ExNlsGetSystemPreferredUILanguages(DWORD flags, PULONG numberOfLanguages, LPWSTR buffer, PULONG size)
{
    EXNLS_LANGUAGE_LIST list;
    /* MUI_LANGUAGE_ID / MUI_LANGUAGE_NAME / MUI_MACHINE_LANGUAGE_SETTINGS. */
    if (flags & ~(MUI_LANGUAGE_ID_ | MUI_LANGUAGE_NAME_ | MUI_MACHINE_LANGUAGE_SETTINGS_)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if ((flags = CheckGetArguments(flags, numberOfLanguages, buffer, size)) == 0xFFFFFFFFUL) return FALSE;
    list.count = 0;
    AppendSpecificLanguage(&list, GetSystemDefaultUILanguage());
    return WriteLanguageList(&list, flags, EXNLS_LIST_LIMIT_USER, numberOfLanguages, buffer, size);
}

BOOL WINAPI ExNlsGetUserPreferredUILanguages(DWORD flags, PULONG numberOfLanguages, LPWSTR buffer, PULONG size)
{
    EXNLS_LANGUAGE_LIST list;
    /* kernel32: MUI_LANGUAGE_ID / MUI_LANGUAGE_NAME (and bit 1, which only
       chooses whether partial languages are listed -- Windows 2000 has none). */
    if (flags & 0xFFFFFFF1UL) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if ((flags = CheckGetArguments(flags, numberOfLanguages, buffer, size)) == 0xFFFFFFFFUL) return FALSE;
    list.count = 0;
    AppendSpecificLanguage(&list, GetUserDefaultUILanguage());
    /* A user without a language of his own has the system's (Vista falls back
       to RtlGetSystemPreferredUILanguages). */
    if (list.count == 0) AppendSpecificLanguage(&list, GetSystemDefaultUILanguage());
    return WriteLanguageList(&list, flags, EXNLS_LIST_LIMIT_USER, numberOfLanguages, buffer, size);
}

BOOL WINAPI ExNlsGetThreadPreferredUILanguages(DWORD flags, PULONG numberOfLanguages, LPWSTR buffer, PULONG size)
{
    EXNLS_THREAD_UI_LANGUAGES *state = ThreadState(FALSE);
    EXNLS_LANGUAGE_LIST merged, written;
    DWORD filters = state != NULL ? state->filters : 0;
    WORD systemLanguage = GetSystemDefaultUILanguage();
    BOOL everyNeutral;
    int i;

    /* Vista's RtlGetThreadPreferredUILanguages checks, in its order. */
    if ((flags & 0xFFFEFC83UL) != 0 || ((flags & MUI_LANGUAGE_ID_) && (flags & MUI_LANGUAGE_NAME_))) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!(flags & (MUI_LANGUAGE_ID_ | MUI_LANGUAGE_NAME_))) flags |= MUI_LANGUAGE_NAME_;
    if ((flags & 0x10000UL) != 0) {
        /* The machine's languages alone (Vista's internal request). */
        if (flags & (MUI_THREAD_LANGUAGES_ | MUI_MERGE_SYSTEM_FALLBACK_ | MUI_MERGE_USER_FALLBACK_)) {
            SetLastError(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        flags |= MUI_MERGE_SYSTEM_FALLBACK_ | MUI_MERGE_USER_FALLBACK_;
    }
    if ((flags & MUI_THREAD_LANGUAGES_) && (flags & (MUI_MERGE_SYSTEM_FALLBACK_ | MUI_MERGE_USER_FALLBACK_))) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!(flags & (MUI_THREAD_LANGUAGES_ | MUI_MERGE_SYSTEM_FALLBACK_ | MUI_MERGE_USER_FALLBACK_)))
        flags |= MUI_MERGE_USER_FALLBACK_;
    if (size == NULL || numberOfLanguages == NULL || (*size != 0 && buffer == NULL) ||
        ((flags & MUI_CONSOLE_FILTER_) && (flags & MUI_COMPLEX_SCRIPT_FILTER_))) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    merged.count = 0;
    if (state != NULL && !(flags & 0x10000UL))
        for (i = 0; i < state->count; i++) AppendSpecificLanguage(&merged, state->languages[i]);
    if (!(flags & MUI_THREAD_LANGUAGES_)) {
        /* Then the user's language and the system's, through the thread's
           console filters. */
        if (!(flags & 0x10000UL)) AppendFilteredLanguage(&merged, GetUserDefaultUILanguage(), filters);
        AppendFilteredLanguage(&merged, systemLanguage, filters);
        /* Each language followed by its neutral parent: all of them with
           MUI_MERGE_SYSTEM_FALLBACK, else the system's language only
           (Vista's RtlpAddNeutralToMergedList). */
        everyNeutral = (flags & MUI_MERGE_SYSTEM_FALLBACK_) != 0;
        written.count = 0;
        for (i = 0; i < merged.count; i++) {
            WORD neutralId;
            const WCHAR *neutralName;
            AppendLanguage(&written, merged.entries[i].languageId, merged.entries[i].name);
            if ((everyNeutral || merged.entries[i].languageId == systemLanguage) &&
                NeutralOf(merged.entries[i].languageId, &neutralId, &neutralName))
                AppendLanguage(&written, neutralId, neutralName);
        }
        return WriteLanguageList(&written, flags, EXNLS_LIST_LIMIT_THREAD, numberOfLanguages, buffer, size);
    }
    return WriteLanguageList(&merged, flags, EXNLS_LIST_LIMIT_THREAD, numberOfLanguages, buffer, size);
}

/* One language of SetThreadPreferredUILanguages' list: a locale name, or with
   MUI_LANGUAGE_ID four hexadecimal digits. Returns its LANGID, 0 to skip it
   (Vista skips what it cannot read), or 0xFFFFFFFF for a default-locale ID,
   which Vista refuses (STATUS_NOT_SUPPORTED). */
static DWORD ParseLanguage(const WCHAR *text, DWORD flags)
{
    if (flags & MUI_LANGUAGE_ID_) {
        DWORD value = 0;
        int i;
        for (i = 0; text[i] != 0; i++) {
            WCHAR c = text[i];
            DWORD digit;
            if (c >= '0' && c <= '9') digit = (DWORD)(c - '0');
            else if (c >= 'a' && c <= 'f') digit = (DWORD)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') digit = (DWORD)(c - 'A' + 10);
            else return 0;
            value = (value << 4) | digit;
            if (value > 0xFFFFFUL) return 0;
        }
        if (value == 0x0400 || value == 0x0C00 || value == 0x0800 || value == 0x1400 || value == 0x1000)
            return 0xFFFFFFFFUL;
        return LocaleOfLanguage((WORD)value) != NULL ? (value & 0xFFFFUL) : 0;
    } else {
        LCID locale = ExNlsLocaleFromName(text);
        if (text[0] == 0 || locale == 0 || locale == EXNLS_LOCALE_INVARIANT) return 0;
        return locale & 0xFFFFUL;
    }
}

BOOL WINAPI ExNlsSetThreadPreferredUILanguages(DWORD flags, LPCWSTR buffer, PULONG numberOfLanguages)
{
    EXNLS_THREAD_UI_LANGUAGES *state;
    DWORD filterFlags = flags & (MUI_CONSOLE_FILTER_ | MUI_COMPLEX_SCRIPT_FILTER_ | MUI_RESET_FILTERS_);

    /* Vista's checks (kernel32 lets a console filter come without a count). */
    if ((numberOfLanguages == NULL && filterFlags == 0) || (flags & 0xFFFF7CF2UL) != 0 ||
        ((flags & MUI_LANGUAGE_ID_) && (flags & MUI_LANGUAGE_NAME_)) ||
        ((flags & MUI_CONSOLE_FILTER_) && (flags & MUI_COMPLEX_SCRIPT_FILTER_)) ||
        ((flags & MUI_RESET_FILTERS_) && (flags & (MUI_CONSOLE_FILTER_ | MUI_COMPLEX_SCRIPT_FILTER_)))) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!(flags & (MUI_LANGUAGE_ID_ | MUI_LANGUAGE_NAME_))) flags |= MUI_LANGUAGE_NAME_;

    if (filterFlags != 0) {
        /* A filter request carries no languages. */
        if (buffer != NULL) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
        state = ThreadState(TRUE);
        if (state == NULL) { SetLastError(EXNLS_ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        state->filters = (flags & MUI_RESET_FILTERS_) ? 0 : (flags & (MUI_CONSOLE_FILTER_ | MUI_COMPLEX_SCRIPT_FILTER_));
        return TRUE;
    }

    if (buffer == NULL || (buffer[0] == 0 && buffer[1] == 0)) {
        /* No list (or an empty one) clears the thread's languages. */
        state = ThreadState(FALSE);
        if (state != NULL) state->count = 0;
        return TRUE;
    } else {
        WORD languages[EXNLS_THREAD_LANGUAGE_LIMIT];
        int count = 0, i;
        const WCHAR *entry = buffer;
        while (*entry != 0 && count < EXNLS_THREAD_LANGUAGE_LIMIT) {
            int length = 0;
            DWORD language;
            while (entry[length] != 0) length++;
            language = ParseLanguage(entry, flags);
            if (language == 0xFFFFFFFFUL) { SetLastError(EXNLS_ERROR_NOT_SUPPORTED); return FALSE; }
            if (language != 0) {
                for (i = 0; i < count && languages[i] != (WORD)language; i++) { }
                if (i == count) languages[count++] = (WORD)language;
            }
            entry += length + 1;
        }
        /* Not one language this machine serves: Vista's STATUS_UNSUCCESSFUL. */
        if (count == 0) { SetLastError(EXNLS_ERROR_GEN_FAILURE); return FALSE; }
        state = ThreadState(TRUE);
        if (state == NULL) { SetLastError(EXNLS_ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        for (i = 0; i < count; i++) state->languages[i] = languages[i];
        state->count = count;
        *numberOfLanguages = (ULONG)count;
        return TRUE;
    }
}
