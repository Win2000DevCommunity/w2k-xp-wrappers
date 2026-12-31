#!/usr/bin/env python3
"""
exspoofgui_refusal_hosttest.py -- verify modules/exspoofgui/exspoofgui_refusal.c
on the build host: which newer Windows a program's message asks for.

The messages are of the kinds programs show:

  * Inno Setup's own text for a Windows that is too old, in the languages it
    comes with -- some name Windows first and the number behind it, some the
    other way round;
  * texts of NSIS, InstallShield and other setup programs, of games and of
    programs that look for themselves: single names, lists, "R2", service packs,
    trademark signs, abbreviations;
  * texts that name no Windows, or the one the program sees: the next one;
  * and texts that ask for something else: nothing may come of them.

Usage:  python3 test/host/exspoofgui_refusal_hosttest.py   (exit status 0 = all pass)
"""
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import HERE, ROOT, LineDriver, build_driver, check, report, temporary_path  # noqa: E402

DRIVER = temporary_path("exspoofgui_refusal_hostdriver")
MODULE = os.path.join(ROOT, "modules", "exspoofgui")

# Inno Setup's WinVersionTooLowError, "%1" = Windows and "%2" the number.
INNO_SETUP = {
    "Arabic":     "هذا البرنامج يتطلب %1 الإصدار %2 أو أحدث.",
    "Armenian":   "Ծրագիրը պահանջում է %1 տարբերակ %2 կամ ավելի նորը.",
    "Basque":     "Programa honek %1 bertsioa %2 edo berriagoa behar du.",
    "Brazilian":  "Este programa requer o %1 versão %2 ou superior.",
    "Bulgarian":  "Програмата изисква %1 версия %2 или по-нова.",
    "Catalan":    "Aquest programa requereix %1 versió %2 o posterior.",
    "Chinese":    "此程序需要 %1 版本 %2 或更高。",
    "ChineseT":   "這個安裝程式必須在 %1 版本 %2 或以上的系統執行。",
    "Corsican":   "Stu prugramma richiede a versione %2 o più ricente di %1.",
    "Czech":      "Tento program vyžaduje %1 verzi %2 nebo vyšší.",
    "Danish":     "Programmet kræver %1 version %2 eller senere.",
    "Dutch":      "Dit programma vereist %1 versie %2 of hoger.",
    "English":    "This program requires %1 version %2 or later.",
    "Finnish":    "Tämä ohjelma vaatii %1-version %2 tai myöhemmän.",
    "French":     "Ce programme requiert la version %2 ou supérieure de %1.",
    "German":     "Dieses Programm benötigt %1 Version %2 oder höher.",
    "Greek":      "Αυτό το πρόγραμμα απαιτεί %1 έκδοση %2 ή μεταγενέστερη.",
    "Hebrew":     "תוכנה זו דורשת %1 גרסה %2 ומעלה.",
    "Hungarian":  "A program futtatásához %1 %2 vagy későbbi szükséges.",
    "Italian":    "Questo programma richiede %1 versione %2 o successiva.",
    "Japanese":   "このプログラムの実行には %1 %2 以降が必要です。",
    "Korean":     "이 프로그램의 실행을 위해서는 %1 버전 %2 이상이 필요합니다.",
    "Norwegian":  "Dette programmet krever %1 versjon %2 eller nyere.",
    "Polish":     "Ten program wymaga %1 w wersji %2 lub nowszej.",
    "Portuguese": "Este programa requer a versão %2 ou posterior do %1.",
    "Russian":    "Эта программа требует %1 версии %2 или выше.",
    "Slovak":     "Tento program vyžaduje %1 verziu %2 alebo vyššiu.",
    "Slovenian":  "Program zahteva %1 različico %2 ali novejšo.",
    "Spanish":    "Este programa requiere %1 versión %2 o posterior.",
    "Swedish":    "Detta program kräver %1 version %2 eller senare.",
    "Turkish":    "Bu program, %1 %2 sürümü veya daha sonrasını gerektirir.",
    "Ukrainian":  "Ця програма потребує %1 версії %2 або новішої.",
}

# (what the program sees, its message, the Windows to give it)
NAMED = [
    ("xpsp3", "This program requires Windows Vista or later.", "vista"),
    ("xpsp3", "Sorry, Firefox can't be installed. This version of Firefox requires Microsoft Windows 7 or newer. "
              "Please click the OK button for additional information.", "win7"),
    ("xpsp3", "Désolé, Firefox ne peut être installé. Cette version de Firefox nécessite Microsoft Windows 7 ou "
              "une version plus récente.", "win7"),
    ("xpsp3", "Microsoft® Windows® 7 is required.", "win7"),
    ("xpsp3", "Requires Windows(R) 8.1 or Windows(TM) 10", "win81"),
    ("xpsp3", "Requires Microsoft Windows™ Vista™", "vista"),
    ("xpsp3", "Windows XP/Vista/7 only", "vista"),
    ("vista", "Windows XP/Vista/7 only", "win7"),
    ("win7",  "Windows XP/Vista/7/8/8.1/10 are supported", "win8"),
    ("xpsp3", "Windows 7, Windows 8, Windows 10", "win7"),
    ("xpsp3", "Supported operating systems:\r\n- Windows Server 2003\r\n- Windows Vista\r\n- Windows 7", "vista"),
    ("xpsp3", "Windows Server 2003 or later is required.", "2003"),
    ("xpsp3", "Requires Windows Server 2008 R2 or Windows Server 2012", "win7"),
    ("xpsp3", "Requires Windows Server 2008", "vista"),
    ("win7",  "Windows Server 2012 R2 is needed", "win81"),
    ("vista", "Windows Home Server 2011 or Windows 7", "win7"),
    ("xpsp3", "Windows NT 6.0 or higher required", "vista"),
    ("xpsp3", "This installer needs NT 6.1.", "win7"),
    ("xpsp3", "You need at least Windows XP SP3 (32-bit), Vista SP1 (x86/x64) or 7", "vista"),
    ("vista", "You need at least Windows XP SP3 (32-bit), Vista SP1 (x86/x64) or 7", "win7"),
    ("xpsp3", "Windows XP Service Pack 3 and Windows Vista Service Pack 1 or later", "vista"),
    ("xpsp3", "Win7 or higher", "win7"),
    ("xpsp3", "Only for WinVista!", "vista"),
    ("xpsp3", "Win XP is too old, Win 10 is needed", "win10"),
    ("xpsp3", "Windows7以降が必要です", "win7"),
    ("xpsp3", "このソフトはWindows Vista以降専用です。", "vista"),
    ("xpsp3", "本软件仅支持Windows 7及以上版本的操作系统。", "win7"),
    ("xpsp3", "이 프로그램은 Windows 7 이상에서만 실행됩니다.", "win7"),
    ("xpsp3", "このプログラムはＷｉｎｄｏｗｓ　Ｖｉｓｔａ以降で動作します。", "vista"),
    ("xpsp3", "Windows Vista、7、8、10に対応しています。", "vista"),
    ("vista", "Windows Vista、7、8、10に対応しています。", "win7"),
    ("win7",  "対応OS:Windows Vista／7／8／10", "win8"),
    ("xpsp3", "Для установки требуется Windows 7 или более новая версия.", "win7"),
    ("xpsp3", "Нужна Windows Vista, 7 или 8", "vista"),
    ("vista", "Нужна Windows Vista, 7 или 8", "win7"),
    ("xpsp3", "Dieses Setup benötigt Windows Vista oder Windows 7.", "vista"),
    ("xpsp3", "Windows 95/98/ME/NT 4.0/2000/XP/Vista", "vista"),
    ("xpsp3", "Requires Windows 6.1 or later", "win7"),
    ("xpsp3", "Windows 10.0.17763 is required", "win10"),
    ("xpsp3", "Windows 11 required", "win10"),
    ("xpsp3", "Setup needs WINDOWS VISTA.", "vista"),
    ("xpsp3", "You are running Windows XP. This product needs Windows 10, version 1809.", "win10"),
    ("xpsp3", "Windows 2000 and Windows XP are no longer supported. Please upgrade to Windows 7.", "win7"),
]

# None is named, or the one the program sees: the next one -- or the number that is somewhere else.
NEXT = [
    ("xpsp3", "This version of Windows is not supported.", "vista"),
    ("vista", "This version of Windows is not supported.", "win7"),
    ("win7",  "This version of Windows is not supported.", "win10"),
    ("win81", "This version of Windows is not supported.", "win10"),
    ("2003",  "This version of Windows is not supported.", "vista"),
    ("win10", "This version of Windows is not supported.", "-"),
    ("xpsp3", "This program does not support the version of Windows your computer is running.", "vista"),
    ("xpsp3", "This application doesn't support your Windows.", "vista"),
    ("xpsp3", "This application doesn’t support your Windows.", "vista"),
    ("xpsp3", "Windows XP is not supported.", "vista"),
    ("xpsp3", "Your operating system (Windows XP) is too old.", "vista"),
    ("xpsp3", "Unsupported Windows version", "vista"),
    ("xpsp3", "Incompatible with this Windows", "vista"),
    ("xpsp3", "Windows version must be 6.1 or higher", "win7"),
    ("xpsp3", "Votre version de Windows n'est pas prise en charge.", "vista"),
    ("xpsp3", "Votre système d'exploitation Windows n'est pas compatible.", "vista"),
    ("xpsp3", "Diese Windows-Version wird nicht unterstützt.", "vista"),
    ("xpsp3", "Ihr Windows ist mit diesem Programm nicht kompatibel.", "vista"),
    ("xpsp3", "Esta versión de Windows no es compatible.", "vista"),
    ("xpsp3", "Questa versione di Windows non è supportata.", "vista"),
    ("xpsp3", "Esta versão do Windows não é suportada.", "vista"),
    ("xpsp3", "Deze Windows-versie wordt niet ondersteund.", "vista"),
    ("xpsp3", "Данная версия Windows не поддерживается.", "vista"),
    ("xpsp3", "ВЕРСИЯ WINDOWS НЕ ПОДХОДИТ", "vista"),
    ("xpsp3", "Ta wersja systemu Windows nie jest obsługiwana.", "vista"),
    ("xpsp3", "Bu Windows sürümü desteklenmiyor.", "vista"),
    ("xpsp3", "Windows İşletim Sistemi uygun değil", "vista"),
    ("xpsp3", "このバージョンのWindowsには対応していません。", "vista"),
    ("xpsp3", "지원되지 않는 Windows 버전입니다.", "vista"),
    ("xpsp3", "不支持此版本的 Windows。", "vista"),
    ("xpsp3", "不支援此版本的 Windows。", "vista"),
    ("xpsp3", "إصدار Windows هذا غير مدعوم.", "vista"),
    ("xpsp3", "Tato verze systému Windows není podporována.", "vista"),
    ("xpsp3", "Ez a Windows-verzió nem támogatott.", "vista"),
    ("xpsp3", "Αυτή η έκδοση των Windows δεν υποστηρίζεται.", "vista"),
    ("xpsp3", "גרסת Windows זו אינה נתמכת.", "vista"),
    ("xpsp3", "Den här versionen av Windows stöds inte.", "vista"),
    ("xpsp3", "Tätä Windows-versiota ei tueta.", "vista"),
]

# Another version changes nothing about these.
OTHER = [
    ("xpsp3", ""),
    ("xpsp3", "Are you sure you want to quit?"),
    ("xpsp3", "Windows XP or later is required."),              # which it sees: it looks at something else
    ("xpsp3", "This program requires Windows 2000 or later."),
    ("xpsp3", "Version 6.1 of the program is already installed."),
    ("xpsp3", "This version requires Internet Explorer 6.0 or later."),
    ("xpsp3", "Windows Installer 4.5 is required. Please install a newer version of Windows Installer."),
    ("xpsp3", "Windows Media Player 10 is not supported."),
    ("xpsp3", "Requires Windows Media Player version 9"),
    ("xpsp3", "Not enough memory: Windows XP, 10 MB free"),
    ("xpsp3", "You need Windows XP and 8 GB of free disk space."),
    ("xpsp3", "Нужны Windows XP и 10 МБ на диске."),
    ("xpsp3", "Please close all Windows applications before you continue."),
    ("xpsp3", "You must restart Windows before you can use this program."),
    ("xpsp3", "Le vista de la montagne est supportée"),
    ("xpsp3", "Buona vista! versione 6"),
    ("xpsp3", "This is not a valid Win32 application."),
    ("xpsp3", "Visit http://windowsupdate.microsoft.com for the newest version."),
    ("win10", "Windows 11 required"),
]


def main():
    build_driver(DRIVER, [os.path.join(HERE, "exspoofgui_refusal_hostdriver.c"),
                          os.path.join(MODULE, "exspoofgui_refusal.c")],
                 include_dirs=[MODULE], extra_flags=("-fshort-wchar",))
    driver = LineDriver(DRIVER)

    def ask(told, message):
        return driver.call("next", told, message.encode("utf-16-le").hex() or "-")

    for language, text in INNO_SETUP.items():
        for number, told, expected in (("6.0", "xpsp3", "vista"), ("6.1", "xpsp3", "win7"), ("6.1.7601", "vista", "win7"),
                                       ("10.0", "xpsp3", "win10"), ("6.2", "win7", "win8")):
            message = text.replace("%1", "Windows").replace("%2", number)
            check(ask(told, message) == expected, "Inno Setup, %s, %s" % (language, number),
                  "%s: %s" % (ask(told, message), message))
    for told, message, expected in NAMED + NEXT:
        check(ask(told, message) == expected, "%s: %s" % (told, message.replace("\r\n", " | ")), ask(told, message))
    for told, message in OTHER:
        check(ask(told, message) == "-", "nothing newer is asked for: %s" % message, ask(told, message))

    # Whatever a message holds: no read beyond it (AddressSanitizer), and only a newer Windows.
    order = ["xprtm", "2003", "vista", "win7", "win8", "win81", "win10"]
    pieces = ["Windows", "Win", "XP", "Vista", "7", "8.1", "10", "6.0", "6.", ".", "(", ")", "(R", "Server", "2008", "R2",
              "NT", "SP", "Service", "Pack", "1", ",", "/", " ", " ", " ", "\u00ae", "\u3000", "\u7248\u672c", "vers", "MB",
              "Windows 7", "Ｗｉｎｄｏｗｓ", "\u202f", "or", "supported"]
    source, wrong = random.Random(584), 0
    for _ in range(4000):
        message = "".join(source.choice(pieces) for _ in range(source.randrange(1, 14)))
        told = source.choice(order)
        answer = ask(told, message)
        if answer != "-" and order.index(answer) <= order.index(told):
            wrong += 1
    check(wrong == 0, "random messages: never an older Windows", "%d" % wrong)
    long_message = "x" * 5000 + " Windows 7"
    check(ask("xpsp3", long_message) == "-", "a very long text is cut")
    return report()


if __name__ == "__main__":
    sys.exit(main())
