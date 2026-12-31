/*===========================================================================
  exspoofgui_refusal.c -- whether a program's message says that it wants a newer
                          Windows, and which.

  A setup program that does not like the Windows it sees says so and ends:
      "This program requires Windows Vista or later."
      "Ce programme requiert la version 6.0 ou supérieure de Windows."
      "Windows XP/Vista/7 only"
  In every language, and in every script, the names of the Windows are the same,
  and so are their numbers. So the message is not understood here, but searched
  for them. Of those newer than the Windows the program has seen the oldest is
  the answer -- a desktop's Windows before a server's.

  WHAT IS A WINDOWS' NAME
    * After the word "Windows" (or "Win"; "(R)", "TM" and the like between them
      do not matter): XP, Vista, 7, 8, 8.1, 10, 11, [Server] 2003, 2008, 2012,
      2016 ..., some with "R2"; NT and its number.
    * A version, "6.0" or "6.1.7601": right after the word, or after one more
      word ("Windows version 6.0", in any language).
    * More names in a list, "Windows XP, Vista or 7": after a mark (, / & + - and
      the like) or a short word. A service pack or "(32-bit)" may be in between.
      A number in it must not have a unit: "Windows XP, 10 MB".
    * "Vista" and "NT 6.0" without the word: nothing else is called so.

  WHEN NONE IS NAMED
  "This version of Windows is not supported." Then the message has to speak of
  Windows -- not of something called so, "Windows Installer" -- and of a version,
  an operating system, of what is supported or compatible: those words are known
  here in some thirty languages. A number of a Windows elsewhere in the text is
  the answer, "la version 6.0 ou supérieure de Windows"; without one it is the
  next Windows that programs draw a line at. The same when the only one named is
  what the program sees, "Windows XP is not supported": it cannot be asking for
  that.

  Pure computation, no Win32: test/host/exspoofgui_refusal_hosttest.py asks it
  about messages of real programs in many languages.
===========================================================================*/
#include "exspoofgui_refusal.h"
#include "exverpresets.h"

/* A Windows version in one number: major * 256 + minor; 0 is none. */
#define VERSION(major, minor)  ((unsigned)(major) * 256u + (unsigned)(minor))

static BOOL IsDigit(WCHAR character)
{
    return character >= '0' && character <= '9';
}

/* Letters and digits of any script: whatever is not a space, a mark or a sign.
   (The blocks of signs and marks that are used beside the names of Windows.) */
static BOOL IsWordCharacter(WCHAR character)
{
    if (character < 0x80u)
        return IsDigit(character) || (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z');
    if (character < 0xC0u) return FALSE;                   /* the Latin signs: NBSP, (R), quotation marks */
    if (character == 0xD7u || character == 0xF7u) return FALSE;
    if (character >= 0x2000u && character < 0x2C00u) return FALSE;    /* punctuation, TM, arrows, shapes */
    if (character >= 0x3000u && character < 0x3040u) return FALSE;    /* the marks of Chinese and Japanese */
    return character != 0x060Cu && character != 0x061Bu && character != 0x061Fu;      /* the Arabic comma ... */
}

static BOOL IsSpace(WCHAR character)
{
    return character == ' ' || character == '\t' || character == '\r' || character == '\n' ||
           character == 0xA0u || character == 0x3000u || character == 0x200Eu || character == 0x200Fu ||
           character == 0x202Fu;
}

static const WCHAR *SkipSpaces(const WCHAR *text)
{
    while (IsSpace(*text)) text++;
    return text;
}

/* The scripts that put no spaces between words: Chinese, Japanese, and Korean's
   endings; Thai. "Windows 7" stands right beside their letters. */
static BOOL IsOfUnspacedScript(WCHAR character)
{
    return character >= 0x2E80u || (character >= 0x0E00u && character < 0x0E80u);
}

/* The end of the word at `text` ("8.1" is one, and "x64"). */
static const WCHAR *WordEnd(const WCHAR *text)
{
    const WCHAR *end = text;
    while ((IsWordCharacter(*end) && IsOfUnspacedScript(*end) == IsOfUnspacedScript(*text)) ||
           (end != text && *end == '.' && IsDigit(end[1]) && IsDigit(end[-1])))
        end++;
    return end;
}

/* Whether the characters from `text` to `end` are `word`, in any case. */
static BOOL IsWord(const WCHAR *text, const WCHAR *end, const char *word)
{
    for (; text < end && *word != 0; text++, word++) {
        WCHAR a = *text, b = (WCHAR)*word;
        if (a >= 'a' && a <= 'z') a = (WCHAR)(a - 'a' + 'A');
        if (b >= 'a' && b <= 'z') b = (WCHAR)(b - 'a' + 'A');
        if (a != b) return FALSE;
    }
    return text == end && *word == 0;
}

/* Past what may stand between "Windows" and its name: spaces, (R), (TM), the
   signs for them, "Microsoft"'s quotation marks. */
static const WCHAR *SkipTrademarks(const WCHAR *text)
{
    for (;;) {
        text = SkipSpaces(text);
        if (*text == 0xAEu || *text == 0x2122u || *text == 0xA9u) {
            text++;
        } else if (*text == '(') {
            const WCHAR *mark = text + 1, *end = WordEnd(mark);
            if (*end != ')' || !(IsWord(mark, end, "r") || IsWord(mark, end, "tm") || IsWord(mark, end, "c")))
                return text;
            text = end + 1;
        } else {
            return text;
        }
    }
}

/* The version a number like "6.0" or "6.1.7601" is, if it is one of Windows
   NT's from Windows 2000 on. */
static unsigned VersionNumber(const WCHAR *text, const WCHAR *end)
{
    static const unsigned kVersions[] = { VERSION(5, 0), VERSION(5, 1), VERSION(5, 2), VERSION(6, 0), VERSION(6, 1),
                                          VERSION(6, 2), VERSION(6, 3), VERSION(10, 0) };
    unsigned major = 0, minor = 0, i;

    for (; text < end && IsDigit(*text) && major < 100; text++) major = major * 10 + (*text - '0');
    if (text >= end || *text != '.') return 0;
    for (text++; text < end && IsDigit(*text) && minor < 100; text++) minor = minor * 10 + (*text - '0');
    if (text < end && *text != '.') return 0;                          /* "6.0b": something else */
    for (i = 0; i < sizeof(kVersions) / sizeof(kVersions[0]); i++)
        if (kVersions[i] == VERSION(major, minor)) return kVersions[i];
    return 0;
}

/* Whether a number is an amount: "10 MB", "8 GB", "7 %". */
static BOOL HasUnit(const WCHAR *text)
{
    static const char *const kUnits[] = { "KB", "MB", "GB", "TB", "Ko", "Mo", "Go", "MHz", "GHz", "bit", "bits" };
    const WCHAR *end;
    unsigned i;

    text = SkipSpaces(text);
    if (*text == '%') return TRUE;
    end = WordEnd(text);
    for (i = 0; i < sizeof(kUnits) / sizeof(kUnits[0]); i++) if (IsWord(text, end, kUnits[i])) return TRUE;
    /* The same in Cyrillic: KB, MB, GB, their last letter U+0411. */
    return end - text == 2 && text[1] == 0x0411u;
}

/*
 * One name after "Windows", or the next one in a list. Returns the version (0:
 * no name is there), and moves *text past the name and what belongs to it.
 * *isKnown is also set for the names of older systems, with which a list goes on.
 */
static unsigned ReadName(const WCHAR **text, BOOL *isKnown)
{
    static const struct { const char *Name; unsigned Version, SecondRelease; } kNames[] = {
        { "XP", VERSION(5, 1), 0 }, { "Vista", VERSION(6, 0), 0 }, { "7", VERSION(6, 1), 0 },
        { "8", VERSION(6, 2), 0 }, { "8.1", VERSION(6, 3), 0 }, { "10", VERSION(10, 0), 0 },
        { "11", VERSION(10, 0), 0 },
        { "2003", VERSION(5, 2), VERSION(5, 2) }, { "2008", VERSION(6, 0), VERSION(6, 1) },
        { "2012", VERSION(6, 2), VERSION(6, 3) }, { "2016", VERSION(10, 0), 0 }, { "2019", VERSION(10, 0), 0 },
        { "2022", VERSION(10, 0), 0 }, { "2025", VERSION(10, 0), 0 }
    };
    static const char *const kOlderNames[] = { "95", "98", "98SE", "Me", "2000", "NT", "NT4", "2k" };
    static const char *const kAdditions[]  = { "R2", "SP1", "SP1a", "SP2", "SP3", "SP4", "x64", "x86" };
    const WCHAR *start = SkipTrademarks(*text), *end = WordEnd(start), *next;
    unsigned version = 0, i;

    *isKnown = FALSE;
    if (IsWord(start, end, "Server") || IsWord(start, end, "Home")) {  /* Windows Server 2003, Windows Home Server */
        start = SkipSpaces(end);
        end   = WordEnd(start);
        if (IsWord(start, end, "Server")) { start = SkipSpaces(end); end = WordEnd(start); }
    }
    for (i = 0; i < sizeof(kNames) / sizeof(kNames[0]); i++) {
        if (!IsWord(start, end, kNames[i].Name)) continue;
        if (end - start <= 3 && IsDigit(*start) && HasUnit(end)) return 0;
        version = kNames[i].Version;
        next = SkipSpaces(end);
        if (kNames[i].SecondRelease != 0 && IsWord(next, WordEnd(next), "R2")) version = kNames[i].SecondRelease;
        break;
    }
    if (version == 0) version = VersionNumber(start, end);
    *isKnown = version != 0;
    for (i = 0; !*isKnown && i < sizeof(kOlderNames) / sizeof(kOlderNames[0]); i++)
        *isKnown = IsWord(start, end, kOlderNames[i]);
    if (!*isKnown) return 0;
    if (IsWord(start, end, "NT")) {                                    /* NT 4.0, NT 6.0 */
        next = SkipSpaces(end);
        if (IsDigit(*next)) {
            end = WordEnd(next);
            version = VersionNumber(next, end);
        }
    }

    /* What belongs to it: R2, SP2, "Service Pack 2", x64, (32-bit). */
    for (;;) {
        next = SkipSpaces(end);
        if (*next == '(') {
            for (i = 0; i < 40 && next[i] != 0 && next[i] != ')'; i++) { }
            if (next[i] != ')') break;
            end = next + i + 1;
        } else {
            const WCHAR *word = next, *wordEnd = WordEnd(word);
            if (IsWord(word, wordEnd, "Service") || IsWord(word, wordEnd, "SP")) {
                next = SkipSpaces(wordEnd);
                if (IsWord(next, WordEnd(next), "Pack")) next = SkipSpaces(WordEnd(next));
                if (!IsDigit(*next)) break;
                end = WordEnd(next);
            } else {
                for (i = 0; i < sizeof(kAdditions) / sizeof(kAdditions[0]); i++)
                    if (IsWord(word, wordEnd, kAdditions[i])) break;
                if (i == sizeof(kAdditions) / sizeof(kAdditions[0])) break;
                end = wordEnd;
            }
        }
    }
    *text = end;
    return version;
}

/* Past what joins two names of a list: marks, or one short word (and, oder, ou,
   и ...). FALSE: the list is at its end. */
static BOOL SkipJoint(const WCHAR **text)
{
    const WCHAR *position = SkipTrademarks(*text), *end;
    BOOL  hasMark = FALSE;

    while (*position == ',' || *position == '/' || *position == '&' || *position == '+' || *position == '-' ||
           *position == '|' || *position == ';' || *position == ':' || *position == 0x3001u || *position == 0x2013u ||
           *position == 0x2014u || *position == 0x2022u || *position == 0x30FBu || *position == 0x060Cu) {
        hasMark = TRUE;
        position = SkipSpaces(position + 1);
    }
    end = WordEnd(position);
    if (end != position && end - position <= 5 && !IsDigit(*position)) {
        /* "and", "or later", but not a name ("Vista") itself */
        const WCHAR *name = position;
        BOOL isKnown;
        ReadName(&name, &isKnown);
        if (!isKnown) { position = end; hasMark = TRUE; }
    }
    if (!hasMark) return FALSE;
    *text = position;
    return TRUE;
}

/* The names found in a message. */
typedef struct _NAMES_FOUND {
    unsigned Told;                       /* the version the program sees                             */
    unsigned Newer;                      /* the oldest one newer than that, 0: none                  */
    BOOL     HasTold, HasOlder;          /* that one is named, or older ones                         */
    BOOL     SpeaksOfWindows;            /* "Windows" is there, not as a part of a product's name    */
} NAMES_FOUND;

static BOOL IsServerVersion(unsigned version)
{
    return version == VERSION(5, 2);
}

/* `version` is named (0: an older system without a number here): keep the oldest
   that is newer than the one told, a desktop's Windows before Server 2003. */
static void Consider(unsigned version, NAMES_FOUND *found)
{
    if (version == found->Told) { found->HasTold = TRUE; return; }
    if (version < found->Told) { found->HasOlder = TRUE; return; }
    if (found->Newer == 0 || (IsServerVersion(found->Newer) && !IsServerVersion(version)) ||
        (version < found->Newer && !IsServerVersion(version)))
        found->Newer = version;
}

/* The word "Windows", or "Win" with a name of one after it, at the start of a
   word: its length, or 0. */
static int WindowsWord(const WCHAR *text)
{
    const WCHAR *end = text, *name;
    BOOL isKnown;

    while ((*end >= 'A' && *end <= 'Z') || (*end >= 'a' && *end <= 'z')) end++;
    if (IsWord(text, end, "Windows")) return 7;
    if (end - text < 3 || !IsWord(text, text + 3, "Win")) return 0;
    if (end - text > 3 && !IsWord(text + 3, end, "XP") && !IsWord(text + 3, end, "Vista")) return 0;
    name = text + 3;
    ReadName(&name, &isKnown);
    return isKnown ? 3 : 0;
}

/* Whether "Windows" begins the name of something else, by the word after it. */
static BOOL IsProductName(const WCHAR *text)
{
    static const char *const kProducts[] = {
        "Installer", "Media", "Imaging", "Internet", "Explorer", "Update", "Updates", "Defender", "Firewall",
        "Script", "Scripting", "Live", "Movie", "Mail", "Management", "Communication", "Presentation", "Workflow",
        "PowerShell", "SDK", "Sockets", "Registry", "Search", "Messenger", "Desktop", "Journal", "CE", "Mobile",
        "Phone", "Forms", "Error", "Genuine", "Audio", "Image"
    };
    const WCHAR *end;
    unsigned i;

    text = SkipTrademarks(text);
    end  = WordEnd(text);
    for (i = 0; i < sizeof(kProducts) / sizeof(kProducts[0]); i++) if (IsWord(text, end, kProducts[i])) return TRUE;
    return FALSE;
}

/* Find all names in a message. */
static void FindNames(const WCHAR *message, NAMES_FOUND *found)
{
    const WCHAR *text = message, *end, *next;
    unsigned version;
    BOOL  isKnown;
    int   length;

    while (*text != 0) {
        if (!IsWordCharacter(*text) || (text != message && IsWordCharacter(text[-1]) && text[-1] < 0x80u)) {
            text++;
            continue;
        }
        /* The first character of a word -- or one after a letter of a script
           without spaces. */
        end = WordEnd(text);
        length = WindowsWord(text);
        if (length != 0) {
            if (!IsProductName(text + length)) found->SpeaksOfWindows = TRUE;
            next = text + length;
            version = ReadName(&next, &isKnown);
            if (!isKnown && !IsProductName(text + length)) {
                /* "Windows version 6.0": one word may be in between. */
                next = SkipTrademarks(text + length);
                next = SkipSpaces(WordEnd(next));
                version = VersionNumber(next, WordEnd(next));
                isKnown = version != 0;
                if (isKnown) next = WordEnd(next);
            }
            while (isKnown) {
                Consider(version, found);
                end = next;
                if (!SkipJoint(&next) || WindowsWord(next) != 0) break;
                version = ReadName(&next, &isKnown);
            }
            text = end > text + length ? end : text + length;
        } else if (IsWord(text, end, "Vista") && *text == 'V') {
            Consider(VERSION(6, 0), found);
            text = end;
        } else if (IsWord(text, end, "NT")) {
            next = SkipSpaces(end);
            version = VersionNumber(next, WordEnd(next));
            if (version != 0) Consider(version, found);
            text = end;
        } else {
            text = *text < 0x80u ? end : text + 1;
        }
    }
}

/* The small letter of a letter: Latin, Greek and Cyrillic. */
static WCHAR SmallLetter(WCHAR letter)
{
    if (letter >= 'A' && letter <= 'Z')         return (WCHAR)(letter + 0x20);
    if (letter < 0xC0u)                         return letter;
    if (letter <= 0xDEu)                        return letter == 0xD7u ? letter : (WCHAR)(letter + 0x20);
    if (letter == 0x0130u)                      return 'i';                       /* the Turkish I with a dot */
    if (letter >= 0x0139u && letter <= 0x0148u) return (WCHAR)(letter + (letter & 1));
    if (letter >= 0x0100u && letter <= 0x0177u) return (WCHAR)(letter | 1);
    if (letter >= 0x0391u && letter <= 0x03A9u) return (WCHAR)(letter + 0x20);
    if (letter >= 0x0400u && letter <= 0x040Fu) return (WCHAR)(letter + 0x50);
    if (letter >= 0x0410u && letter <= 0x042Fu) return (WCHAR)(letter + 0x20);
    return letter;
}

/*
 * Whether a message speaks of a version, an operating system, or of what is
 * supported or compatible. The beginnings of those words, in small letters.
 */
static BOOL SpeaksOfVersions(const WCHAR *message)
{
    static const WCHAR *const kBeginnings[] = {
        /* version: the Latin script's languages, then the others */
        L"vers", L"wersj", L"verz", L"različic", L"sürüm", L"верс",
        L"верз", L"έκδοσ", L"εκδόσ",
        L"גרס", L"إصدار", L"バージョン", L"버전",
        L"版本",
        /* operating system */
        L"operating", L"exploitation", L"betriebssystem", L"operativ", L"operacional", L"operare", L"besturing",
        L"operacyjn", L"operačn", L"operációs", L"operacijsk", L"käyttöjärjestelm",
        L"işletim", L"операцион",
        L"операцій", L"λειτουργικ",
        L"הפעלה", L"التشغيل",
        L"オペレーティング", L"운영", L"操作系",
        L"作業系統",
        /* supported ("support" alone is also who helps; "doesn't support") */
        L"supported", L"unsupported", L"not support", L"t support", L"supporte", L"en charge",
        L"unterstütz", L"soporta", L"admite", L"admitid", L"supportat", L"suporta", L"ondersteun",
        L"obsług", L"nieobsług", L"destekle", L"поддерж",
        L"підтрим", L"podporov", L"nepodporov", L"támogat", L"podržan",
        L"stöd", L"understøtt", L"støtt", L"υποστηρ",
        L"נתמ", L"תומכ", L"مدعوم", L"يدعم",
        L"تدعم", L"サポート", L"対応", L"지원", L"支持",
        L"支援",
        /* compatible */
        L"compat", L"incompat", L"kompat", L"inkompat", L"niekompat", L"nekompat", L"uyumlu",
        L"совмест", L"несовмест",
        L"сумісн", L"несумісн",
        L"συμβατ", L"תואמ", L"תואם",
        L"متوافق", L"互換", L"호환", L"兼容", L"相容"
    };
    const WCHAR *text;
    unsigned i, length;

    for (text = message; *text != 0; text++) {
        /* A word of an alphabet with capitals begins after what is no letter; the
           other scripts write articles and more in one with the word. */
        BOOL insideWord = text != message && text[-1] < 0x0590u && *text < 0x0590u && IsWordCharacter(text[-1]) &&
                          IsWordCharacter(*text);
        for (i = 0; i < sizeof(kBeginnings) / sizeof(kBeginnings[0]); i++) {
            for (length = 0; kBeginnings[i][length] != 0; length++)
                if (SmallLetter(text[length]) != kBeginnings[i][length]) break;
            if (kBeginnings[i][length] == 0 && !insideWord) return TRUE;
        }
    }
    return FALSE;
}

/* The oldest number of a Windows newer than `told` in a message, wherever it is. */
static unsigned FindNumber(const WCHAR *message, unsigned told)
{
    const WCHAR *text = message, *end;
    unsigned best = 0, version;

    while (*text != 0) {
        if (!IsWordCharacter(*text)) { text++; continue; }
        end = WordEnd(text);
        version = VersionNumber(text, end);
        if (version > told && (best == 0 || version < best)) best = version;
        text = end;
    }
    return best;
}

#define MESSAGE_CAPACITY 1024            /* more of a message is not looked at */

int ExgWindowsToTryNext(const WCHAR *message, int told)
{
    /* The Windows programs draw a line at: what is new enough for a program is
       mostly one of these. */
    static const unsigned kLines[] = { VERSION(5, 1), VERSION(6, 0), VERSION(6, 1), VERSION(10, 0) };
    NAMES_FOUND found = { 0, 0, FALSE, FALSE, FALSE };
    WCHAR    text[MESSAGE_CAPACITY];
    unsigned version, i;

    /* Japanese has our letters and digits as wide as its own, too. */
    for (i = 0; message[i] != 0 && i + 1 < MESSAGE_CAPACITY; i++)
        text[i] = message[i] >= 0xFF01u && message[i] <= 0xFF5Eu ? (WCHAR)(message[i] - 0xFEE0u) : message[i];
    text[i] = 0;

    found.Told = VERSION(kExVerPresets[told].major, kExVerPresets[told].minor);
    FindNames(text, &found);
    version = found.Newer;
    if (version == 0 && found.SpeaksOfWindows && (found.HasTold || !found.HasOlder) && SpeaksOfVersions(text)) {
        if (!found.HasTold) version = FindNumber(text, found.Told);
        for (i = 0; version == 0 && i < sizeof(kLines) / sizeof(kLines[0]); i++)
            if (kLines[i] > found.Told) version = kLines[i];
    }
    return version == 0 ? -1 : ExVerRecommendIndex(version / 256u, version % 256u);
}
