/*===========================================================================
  exurlmon_zonequestion.c -- a page wants to open one from a zone with fewer
                             restrictions, and the user is to decide.

  Windows XP SP2's urlmon.dll asks this for CoInternetIsFeatureZoneElevationEnabled
  (exurlmon_feature.c) with a dialog of Internet Explorer's: both addresses, a
  warning, Yes and No, No being the default. The dialog and its texts belong to
  Windows XP (xpsp2res.dll). Here Windows' message box asks the same in the
  language of the user's Windows.

  It comes up only when the security manager answers "ask" (URLPOLICY_QUERY)
  for URL action 2101h. Windows 2000's own does not know this action and leaves
  it at the feature's default; a program's security manager can say so, and the
  settings of a zone that were copied from a Windows XP.
===========================================================================*/
#include "exurlmon_private.h"
#include "exlang.h"                               /* the languages, and which one Windows speaks */

__declspec(dllimport) int WINAPI MessageBoxW(HWND owner, const WCHAR *text, const WCHAR *caption, UINT type);

#define YES_NO_NO_IS_DEFAULT       0x00000104u    /* MB_YESNO | MB_DEFBUTTON2 */
#define WARNING_SIGN               0x00000030u    /* MB_ICONWARNING */
#define ANSWER_YES                 6              /* IDYES */

#define SHOWN_URL_CHARACTERS       100u           /* more of an address does not help anybody */
#define QUESTION_CAPACITY          800u

/* %1: the page that asks, %2: the one it wants to open. */
static const WCHAR *const kQuestions[EX_LANG__COUNT] = {
    [EX_LANG_EN]    = L"This page wants to open a page from a zone with fewer security restrictions.\n\nThis page: %1\nTo be opened: %2\n\nDo you want to allow this?",
    [EX_LANG_FR]    = L"Cette page veut ouvrir une page d'une zone soumise \u00E0 moins de restrictions de s\u00E9curit\u00E9.\n\nCette page : %1\nPage \u00E0 ouvrir : %2\n\nVoulez-vous l'autoriser ?",
    [EX_LANG_DE]    = L"Diese Seite m\u00F6chte eine Seite aus einer Zone mit geringeren Sicherheitseinschr\u00E4nkungen \u00F6ffnen.\n\nDiese Seite: %1\nZu \u00F6ffnende Seite: %2\n\nM\u00F6chten Sie das zulassen?",
    [EX_LANG_ES]    = L"Esta p\u00E1gina quiere abrir una p\u00E1gina de una zona con menos restricciones de seguridad.\n\nEsta p\u00E1gina: %1\nP\u00E1gina que se abrir\u00E1: %2\n\n\u00BFDesea permitirlo?",
    [EX_LANG_IT]    = L"Questa pagina vuole aprire una pagina di un'area con meno restrizioni di protezione.\n\nQuesta pagina: %1\nPagina da aprire: %2\n\nConsentire l'operazione?",
    [EX_LANG_PT]    = L"Esta p\u00E1gina quer abrir uma p\u00E1gina de uma zona com menos restri\u00E7\u00F5es de seguran\u00E7a.\n\nEsta p\u00E1gina: %1\nP\u00E1gina a abrir: %2\n\nDeseja permitir isto?",
    [EX_LANG_NL]    = L"Deze pagina wil een pagina openen uit een zone met minder beveiligingsbeperkingen.\n\nDeze pagina: %1\nTe openen pagina: %2\n\nWilt u dit toestaan?",
    [EX_LANG_RU]    = L"\u042D\u0442\u0430 \u0441\u0442\u0440\u0430\u043D\u0438\u0446\u0430 \u043F\u044B\u0442\u0430\u0435\u0442\u0441\u044F \u043E\u0442\u043A\u0440\u044B\u0442\u044C \u0441\u0442\u0440\u0430\u043D\u0438\u0446\u0443 \u0438\u0437 \u0437\u043E\u043D\u044B \u0441 \u043C\u0435\u043D\u0435\u0435 \u0441\u0442\u0440\u043E\u0433\u0438\u043C\u0438 \u043E\u0433\u0440\u0430\u043D\u0438\u0447\u0435\u043D\u0438\u044F\u043C\u0438 \u0431\u0435\u0437\u043E\u043F\u0430\u0441\u043D\u043E\u0441\u0442\u0438.\n\n\u042D\u0442\u0430 \u0441\u0442\u0440\u0430\u043D\u0438\u0446\u0430: %1\n\u041E\u0442\u043A\u0440\u044B\u0432\u0430\u0435\u043C\u0430\u044F: %2\n\n\u0420\u0430\u0437\u0440\u0435\u0448\u0438\u0442\u044C \u044D\u0442\u043E?",
    [EX_LANG_PL]    = L"Ta strona chce otworzy\u0107 stron\u0119 ze strefy o mniejszych ograniczeniach zabezpiecze\u0144.\n\nTa strona: %1\nStrona do otwarcia: %2\n\nCzy chcesz na to zezwoli\u0107?",
    [EX_LANG_TR]    = L"Bu sayfa, daha az g\u00FCvenlik k\u0131s\u0131tlamas\u0131 olan bir b\u00F6lgeden bir sayfa a\u00E7mak istiyor.\n\nBu sayfa: %1\nA\u00E7\u0131lacak sayfa: %2\n\nBuna izin vermek istiyor musunuz?",
    [EX_LANG_JA]    = L"\u3053\u306E\u30DA\u30FC\u30B8\u306F\u3001\u30BB\u30AD\u30E5\u30EA\u30C6\u30A3\u306E\u5236\u9650\u304C\u3088\u308A\u7DE9\u3044\u30BE\u30FC\u30F3\u306E\u30DA\u30FC\u30B8\u3092\u958B\u3053\u3046\u3068\u3057\u3066\u3044\u307E\u3059\u3002\n\n\u3053\u306E\u30DA\u30FC\u30B8: %1\n\u958B\u304F\u30DA\u30FC\u30B8: %2\n\n\u8A31\u53EF\u3057\u307E\u3059\u304B?",
    [EX_LANG_KO]    = L"\uC774 \uD398\uC774\uC9C0\uAC00 \uBCF4\uC548 \uC81C\uD55C\uC774 \uB354 \uC801\uC740 \uC601\uC5ED\uC758 \uD398\uC774\uC9C0\uB97C \uC5F4\uB824\uACE0 \uD569\uB2C8\uB2E4.\n\n\uC774 \uD398\uC774\uC9C0: %1\n\uC5F4 \uD398\uC774\uC9C0: %2\n\n\uD5C8\uC6A9\uD558\uC2DC\uACA0\uC2B5\uB2C8\uAE4C?",
    [EX_LANG_ZH_CN] = L"\u6B64\u9875\u9762\u8981\u6253\u5F00\u5B89\u5168\u9650\u5236\u8F83\u5C11\u7684\u533A\u57DF\u4E2D\u7684\u9875\u9762\u3002\n\n\u6B64\u9875\u9762: %1\n\u8981\u6253\u5F00\u7684\u9875\u9762: %2\n\n\u662F\u5426\u5141\u8BB8?",
    [EX_LANG_ZH_TW] = L"\u6B64\u7DB2\u9801\u8981\u958B\u555F\u5B89\u5168\u6027\u9650\u5236\u8F03\u5C11\u7684\u5340\u57DF\u4E2D\u7684\u7DB2\u9801\u3002\n\n\u6B64\u7DB2\u9801: %1\n\u8981\u958B\u555F\u7684\u7DB2\u9801: %2\n\n\u662F\u5426\u5141\u8A31?",
    [EX_LANG_AR]    = L"\u062A\u0631\u064A\u062F \u0647\u0630\u0647 \u0627\u0644\u0635\u0641\u062D\u0629 \u0641\u062A\u062D \u0635\u0641\u062D\u0629 \u0645\u0646 \u0645\u0646\u0637\u0642\u0629 \u0630\u0627\u062A \u0642\u064A\u0648\u062F \u0623\u0645\u0627\u0646 \u0623\u0642\u0644.\n\n\u0647\u0630\u0647 \u0627\u0644\u0635\u0641\u062D\u0629: %1\n\u0627\u0644\u0635\u0641\u062D\u0629 \u0627\u0644\u0645\u0637\u0644\u0648\u0628 \u0641\u062A\u062D\u0647\u0627: %2\n\n\u0647\u0644 \u062A\u0631\u064A\u062F \u0627\u0644\u0633\u0645\u0627\u062D \u0628\u0630\u0644\u0643\u061F",
};

/* The beginning of an address, with dots for the rest. */
static ULONG PutUrl(WCHAR *text, ULONG length, const WCHAR *url)
{
    ULONG taken;
    for (taken = 0; url[taken] != 0 && taken < SHOWN_URL_CHARACTERS; taken++) text[length++] = url[taken];
    if (url[taken] != 0) for (taken = 0; taken < 3; taken++) text[length++] = '.';
    return length;
}

BOOL ExUrlmonUserAllowsElevation(HWND owner, const WCHAR *fromUrl, const WCHAR *toUrl)
{
    WCHAR text[QUESTION_CAPACITY];                /* the longest question, and twice 103 characters, fit */
    const WCHAR *question = kQuestions[ExLangIndexFor(GetUserDefaultUILanguage())];
    ULONG length = 0;

    for (; *question != 0 && length < QUESTION_CAPACITY - 2 * SHOWN_URL_CHARACTERS; question++) {
        if (question[0] == '%' && (question[1] == '1' || question[1] == '2')) {
            question++;
            length = PutUrl(text, length, *question == '1' ? fromUrl : toUrl);
        } else {
            text[length++] = *question;
        }
    }
    text[length] = 0;
    return MessageBoxW(owner, text, L"Internet Explorer", YES_NO_NO_IS_DEFAULT | WARNING_SIGN) == ANSWER_YES;
}
