/*===========================================================================
  exnls.c -- ExNls.dll: Windows XP's invariant locale (LOCALE_INVARIANT,
             LCID 0x007F) for Windows 2000.

  WHY
  Windows XP added the invariant locale, a locale of no language and no
  country whose data never changes, for results that must not depend on the
  user's language: comparing keywords, parsing and printing machine-readable
  text. Programs built for XP pass it to the locale functions freely. Windows
  2000 has no such locale; every one of those calls fails there with
  ERROR_INVALID_PARAMETER, and a failed CompareString reads as "not equal".
  Office 2010 shows it plainly: its licence client compares the licence's
  "office-LicenseType" policy with CompareStringW(LOCALE_INVARIANT, ...), and
  on Windows 2000 no licence type ever matched, so File > Help showed neither
  the product's activation status nor its product ID; its COM loader compares
  in-process server names with "mscoree.dll" the same way.

  HOW
  The augmented kernel32 (tools/augment_sysrepl_office.py, applied on the
  machine by the installer's recipe) forwards its locale functions here --
  CompareString, LCMapString, GetStringTypeExW/A, GetStringTypeA, GetLocaleInfo,
  IsValidLocale, the number/currency/date/time formatting functions,
  GetCalendarInfo and the format and calendar enumerations, W and A -- and
  keeps each original routine at an ordinal-only alias (exnls_native.c).
  Every request about any other locale goes to that original unchanged. A
  request about LOCALE_INVARIANT is answered as Windows XP SP3 answers it:
    * sorting, case mapping and character types with Windows' default
      tables, through English (United States), the locale those tables
      belong to (exnls_sorting.c);
    * locale and calendar information from Windows XP's own invariant-locale
      data, with Windows XP's buffer and flag rules (exnls_localeinfo.c,
      exnls_invariant_data.c);
    * formatting with the invariant locale's formats and English names
      (exnls_formats.c), and the enumerations (exnls_enum.c).
  test/nlsinvarianttest.c checks every one of those answers against the
  record of Windows XP SP3's (test/nlsinvariant_xp.h).

  Windows Vista's locale names and named-locale functions and its preferred
  user interface languages are here too (exnls_names.c, exnls_namedex.c,
  exnls_uilang.c, with Vista's data in exnls_vista_locales.c): kernel32's new
  names forward to them, and each turns a name into the LCID Windows 2000's
  own functions serve. So is Vista's linguistic search, FindNLSString(Ex)
  (exnls_findnls.c), walking the very sort tables Windows 2000's
  CompareStringW reads (exnls_sorttables.c).

  CONSTRAINTS
  user32.dll and gdi32.dll import these functions and csrss.exe loads both
  at boot, so this module runs in csrss.exe, winlogon.exe and lsass.exe as
  well as in every program. It imports kernel32.dll only, keeps no state but
  the routine addresses it looks up once, one TLS slot (a thread's preferred
  UI languages, freed at its DLL_THREAD_DETACH), a second one once a program
  enumerates with Vista's lParam forms (exnls_enumex.c: the enumerations in
  progress, on their callers' stacks) and, once a search or a linguistic
  comparison has asked for them, read-only views of Windows 2000's sort-table
  sections; it does nothing else in DllMain.
===========================================================================*/
#include "exnls_private.h"

#define DLL_PROCESS_DETACH_REASON 0
#define DLL_PROCESS_ATTACH_REASON 1
#define DLL_THREAD_DETACH_REASON  3

/* exnls_uilang.c: the TLS slot of each thread's preferred UI languages. */
void ExNlsUiLanguagesProcessAttach(void);
void ExNlsUiLanguagesThreadDetach(void);
void ExNlsUiLanguagesProcessDetach(void);

BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    switch (reason) {
    case DLL_PROCESS_ATTACH_REASON:
        ExNlsResolveNativeRoutines();
        ExNlsUiLanguagesProcessAttach();
        break;
    case DLL_THREAD_DETACH_REASON:
        /* A thread that set its preferred UI languages leaves no block behind. */
        ExNlsUiLanguagesThreadDetach();
        break;
    case DLL_PROCESS_DETACH_REASON:
        /* Unloaded by FreeLibrary (not at process exit, where every thread is
           gone and the heap goes with the process): give the slot back. */
        if (reserved == NULL) {
            ExNlsUiLanguagesProcessDetach();
            ExNlsEnumExProcessDetach();
            ExNlsReleaseSortTables();
        }
        break;
    }
    return TRUE;
}
