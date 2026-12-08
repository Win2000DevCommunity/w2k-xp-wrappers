/*============================================================================
 * exkernel_uilanguage.c -- SetThreadUILanguage (Windows XP) for Windows 2000
 *
 * Windows XP added kernel32!SetThreadUILanguage. Office 2010 calls it through
 * MSO.DLL, which resolves the routine at run time into its table of optional
 * kernel32 entry points and calls it without a NULL test (every Windows it
 * supports has it): on Windows 2000 the slot stays NULL and InfoPath, among
 * others, jumps to address 0 at start-up (IPEDITOR.DLL -> MSO.DLL ordinal 8730,
 * the MsoSetThreadUILanguage wrapper).
 *
 * Reverse-engineered from Windows XP SP3 kernel32 5.1.2600.5512. On XP the
 * function serves console programs, and its argument is ignored (the XP SDK
 * documents this: "Windows XP: This parameter is ignored"). It chooses the
 * language the thread's console can display:
 *
 *   ui       = GetUserDefaultUILanguage()
 *   console  = the console's output code page (GetConsoleOutputCP; 0 when the
 *              process has no console)
 *   system   = the system default locale; its default ANSI and OEM code pages
 *              (LOCALE_IDEFAULTANSICODEPAGE / LOCALE_IDEFAULTCODEPAGE) and its
 *              primary language
 *   chosen   = MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), unless
 *                console != 0, the system language is not one a console cannot
 *                render (Arabic, Hebrew, Thai, Vietnamese), the console code
 *                page is the system's ANSI or OEM code page, and it is also the
 *                UI language's ANSI or OEM code page -- then chosen = ui;
 *   if chosen differs from the thread locale, SetThreadLocale(chosen); should
 *   that fail, the thread locale (as a LANGID) is returned instead of chosen.
 *
 * Every input is the running system's own locale data, so the result is the
 * one XP gives on the same language edition.
 *============================================================================*/
#include "excore.h"

typedef USHORT LANGID;
typedef DWORD  LCID;

__declspec(dllimport) LANGID WINAPI GetUserDefaultUILanguage(void);
__declspec(dllimport) LCID   WINAPI GetSystemDefaultLCID(void);
__declspec(dllimport) LCID   WINAPI GetThreadLocale(void);
__declspec(dllimport) BOOL   WINAPI SetThreadLocale(LCID locale);
__declspec(dllimport) UINT   WINAPI GetConsoleOutputCP(void);
__declspec(dllimport) int    WINAPI GetLocaleInfoW(LCID locale, DWORD type, LPWSTR data, int chars);

#define EXK_LOCALE_IDEFAULTCODEPAGE      0x000Bu   /* the default OEM code page  */
#define EXK_LOCALE_IDEFAULTANSICODEPAGE  0x1004u   /* the default ANSI code page */
#define EXK_LANGID_ENGLISH_US            0x0409u
#define EXK_PRIMARY_LANGUAGE(id)         ((id) & 0x3FFu)
/* Primary languages whose scripts a Windows console cannot render. */
#define EXK_LANG_ARABIC                  0x01u
#define EXK_LANG_HEBREW                  0x0Du
#define EXK_LANG_THAI                    0x1Eu
#define EXK_LANG_VIETNAMESE              0x2Au

/* A locale's code page of the given kind, read as XP reads it: the decimal
   number in the locale's string (0 when the locale has none). */
static UINT ExKernelLocaleCodePage(LCID locale, DWORD type)
{
    WCHAR text[16];
    UINT  value = 0;
    int   i;
    if (GetLocaleInfoW(locale, type, text, 16) <= 0) return 0;
    for (i = 0; i < 16 && text[i] >= '0' && text[i] <= '9'; i++)
        value = value * 10 + (UINT)(text[i] - '0');
    return value;
}

LANGID WINAPI ExKernelSetThreadUILanguage(LANGID LangId)
{
    LANGID uiLanguage      = GetUserDefaultUILanguage();
    LCID   threadLocale    = GetThreadLocale();
    UINT   consoleCodePage = GetConsoleOutputCP();
    LCID   systemLocale    = GetSystemDefaultLCID();
    UINT   systemAnsi      = ExKernelLocaleCodePage(systemLocale, EXK_LOCALE_IDEFAULTANSICODEPAGE);
    UINT   systemOem       = ExKernelLocaleCodePage(systemLocale, EXK_LOCALE_IDEFAULTCODEPAGE);
    DWORD  systemLanguage  = EXK_PRIMARY_LANGUAGE(systemLocale);
    UINT   uiAnsi = 0, uiOem = 0;
    LANGID chosen = EXK_LANGID_ENGLISH_US;

    (void)LangId;                          /* ignored on Windows XP */
    if (uiLanguage != 0) {
        uiAnsi = ExKernelLocaleCodePage(uiLanguage, EXK_LOCALE_IDEFAULTANSICODEPAGE);
        uiOem  = ExKernelLocaleCodePage(uiLanguage, EXK_LOCALE_IDEFAULTCODEPAGE);
    }
    if (consoleCodePage != 0 &&
        systemLanguage != EXK_LANG_ARABIC && systemLanguage != EXK_LANG_HEBREW &&
        systemLanguage != EXK_LANG_THAI   && systemLanguage != EXK_LANG_VIETNAMESE &&
        (consoleCodePage == systemAnsi || consoleCodePage == systemOem) &&
        (consoleCodePage == uiAnsi || consoleCodePage == uiOem))
        chosen = uiLanguage;

    if ((LCID)chosen != threadLocale && !SetThreadLocale((LCID)chosen))
        chosen = (LANGID)threadLocale;
    return chosen;
}
