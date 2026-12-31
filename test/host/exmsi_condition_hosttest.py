#!/usr/bin/env python3
"""
exmsi_condition_hosttest.py -- Windows Installer's conditions as ExMsi evaluates
them (modules/exmsi/exmsi_condition.c), and what Windows a package asks for
(modules/exmsi/exmsi_analysis.c), on the build host.

That the evaluator agrees with Windows Installer 4.5 itself is tested where that
runs, over several thousand conditions (test/packageversiontest.c). Here:

  * conditions of real packages, and the finer points of the language;
  * "unknown": thousands of random conditions with some properties unknown. When
    the evaluator still says true or false, it has to be so for every value the
    unknown properties could have;
  * texts that are no conditions, and very deep ones (AddressSanitizer watches);
  * the decision: which Windows a package gets, for conditions of real packages
    and for packages whose conditions ask for something else.

Usage:  python3 test/host/exmsi_condition_hosttest.py     (exit status 0 = all pass)
"""
import itertools
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import HERE, ROOT, LineDriver, build_driver, check, report, temporary_path  # noqa: E402

DRIVER = temporary_path("exmsi_condition_hostdriver")
MODULE = os.path.join(ROOT, "modules", "exmsi")


def wide(text):
    return text.encode("utf-16-le").hex() if text else "-"


W2K = {"VersionNT": "500", "WindowsBuild": "2195", "ServicePackLevel": "4", "Installed": "", "Version9X": ""}
XP3 = dict(W2K, VersionNT="501", WindowsBuild="2600", ServicePackLevel="3")

# condition, on Windows 2000 SP4, on Windows XP SP3 (as Windows Installer says)
CONDITIONS = [
    ("VersionNT>=501", "false", "true"),
    ("VersionNT >= 501", "false", "true"),
    ("Installed OR (VersionNT >= 501)", "false", "true"),
    ("Installed Or VersionNT>=501", "false", "true"),
    ("(VersionNT = 501 AND ServicePackLevel >= 2) OR VersionNT >= 502", "false", "true"),
    ("NOT (VersionNT=500)", "false", "true"),
    ("NOT VersionNT=500", "false", "true"),                         # NOT is for the comparison, not for the name
    ("VersionNT <> 500 AND NOT Version9X", "false", "true"),
    ('VersionNT = "501"', "false", "true"),
    ('VersionNT ~= "501"', "false", "true"),
    ('"501"=VersionNT', "false", "true"),
    ('VersionNT = "0501"', "false", "false"),                       # a text in quotation marks is no number
    ('VersionNT < "502"', "true", "true"),
    ("WindowsBuild>2195", "false", "true"),
    ("Version9X", "false", "false"),
    ("Not Version9X", "true", "true"),
    ("VersionNT", "true", "true"),
    ("Version9X >= 400", "false", "false"),                         # an empty text is no number
    ("Version9X <> 400", "true", "true"),
    ("VersionNT=500 XOR VersionNT=501", "true", "true"),
    ("VersionNT=500 EQV ServicePackLevel=4", "true", "true"),
    ("VersionNT=500 IMP ServicePackLevel=3", "false", "true"),
    ("VersionNT>=501 AND SOMETHING", "false", "unknown"),
    ("VersionNT>=501 OR SOMETHING", "unknown", "true"),
    ("SOMETHING", "unknown", "unknown"),
    ("NOT SOMETHING", "unknown", "unknown"),
    ("%PATH", "unknown", "unknown"),
    ("$Main=3 AND VersionNT>=501", "false", "unknown"),
    ("?Main=3 OR &Tool=3 OR !Tool=3", "unknown", "unknown"),
    ("", "true", "true"), ("   ", "true", "true"),
    ("1", "true", "true"), ("0", "false", "false"), ('""', "false", "false"), ('"0"', "true", "true"), ("-1", "true", "true"),
    ("not not VersionNT>=501", "false", "true"),
    ("((((VersionNT))))>=501", "unknown", "unknown"),               # a comparison has no parentheses in it
]
PRECEDENCE = [        # NOT, AND, OR, XOR, EQV, IMP
    ("0 AND 0 OR 1", "true"), ("1 OR 0 AND 0", "true"), ("NOT 1 OR 1", "true"), ("NOT 1 AND 1", "false"),
    ("1 XOR 1 OR 1", "false"), ("1 OR 1 XOR 1", "false"), ("0 EQV 1 XOR 1", "true"), ("0 IMP 0 EQV 0", "true"),
    ("(0 IMP 0) EQV 0", "false"), ("1 IMP 0", "false"), ("0 IMP 0", "true"), ("0 IMP 1", "true"),
]
COMPARISONS = [
    ('501="501"', "false"), ('501<>"501"', "true"), ('501>="501"', "false"), ('"501"="501"', "true"), ("0501=501", "true"),
    ("2147483648>2147483647", "true"), ("4294967296=0", "false"), ("-131077<<-3", "true"), ("-1<<-1", "true"), ("-1>>65535", "true"),
    ('""><""', "false"), ('"a"><""', "true"), ('""=""', "true"), ('"a">"A"', "false"), ('"a"<"A"', "true"), ('"B">"a"', "true"),
    ("5>3", "true"), ("-5<3", "true"), ("-5>3", "false"), ("5><3", "true"), ("4><3", "false"), ("131077<<2", "true"),
    ("131077>>5", "true"), ("131077>>2", "false"), ('"abc"><"b"', "true"), ('"abc"><"B"', "false"), ('"abc"~><"B"', "true"),
    ('"abc"<<"ab"', "true"), ('"abc">>"bc"', "true"), ('"abc">>"ab"', "false"), ('"abc"~<<"AB"', "true"), ('"abc"="ABC"', "false"),
    ('"abc"~="ABC"', "true"), ('"b">"a"', "true"), ('"9">"10"', "true"), ('9>10', "false"), ('"9">10', "false"),
    ('"x"=1', "false"), ('"x"<>1', "true"), ('"x"<1', "false"), ('"x">1', "false"), ("2147483647>2147483646", "true"),
    ("-2147483647<0", "true"), ("-2147483648<0", "false"),          # the value Windows Installer has for "no number"
]
NO_CONDITIONS = ["(", ")", "()", "(VersionNT", "VersionNT)", "AND", "VersionNT AND", "AND VersionNT", "VersionNT VersionNT",
                 "VersionNT >", "> 5", "= =", "VersionNT = = 5", "\"abc", "~", "~5", "5 ~ 5", "@", "VersionNT # 5", "99999999999999999999", "-", "VersionNT\n>5",
                 "-x", "%", "$", "NOT", "NOT NOT", "1 OR (", "(" * 400 + "1" + ")" * 400, "NOT " * 400 + "1", "\u00e4=1"]


def main():
    build_driver(DRIVER, [os.path.join(HERE, "exmsi_condition_hostdriver.c"), os.path.join(MODULE, "exmsi_condition.c"),
                          os.path.join(MODULE, "exmsi_analysis.c")],
                 include_dirs=[MODULE], target_32bit=True,
                 extra_flags=("-fshort-wchar", "-fms-extensions", "-Wno-unused-function", "-Wno-attributes"))
    driver = LineDriver(DRIVER)

    def evaluate(condition, properties):
        return driver.call("eval", wide(condition), *["%s=%s" % (wide(name), wide(value)) for name, value in properties.items()])

    for condition, on_w2k, on_xp in CONDITIONS:
        for windows, properties, expected in (("Windows 2000", W2K, on_w2k), ("Windows XP", XP3, on_xp)):
            answer = evaluate(condition, properties)
            check(answer == expected, "%r on %s" % (condition, windows), "%s, expected %s" % (answer, expected))
    for condition, expected in PRECEDENCE + COMPARISONS:
        answer = evaluate(condition, {})
        check(answer == expected, "%r" % condition, "%s, expected %s" % (answer, expected))
    for text in NO_CONDITIONS:
        check(evaluate(text, W2K) == "unknown", "%r is no condition" % text[:30])
    check(evaluate("LONG" * 40 + "=1", {}) == "unknown", "a name too long is an unknown property")
    check(evaluate('VersionNT="%s"' % ("5" * 300), W2K) == "unknown", "a text too long is unknown")
    check(evaluate("(" * 9 + "VersionNT=500" + ")" * 9, W2K) == "true", "nine parentheses")

    # ---- what is said although something is unknown holds whatever it is ----
    random.seed(582)
    domain = ["", "0", "1", "3", "abc"]
    known = {"KNOWN": "3", "TEXT": "abc", "UNSET": ""}

    def value():
        return random.choice(["U1", "U2", "KNOWN", "TEXT", "UNSET", "0", "1", "3", '"abc"', '"3"', '""'])

    def expression(depth):
        if depth == 0 or random.random() < 0.25:
            if random.random() < 0.3:
                return value()
            return value() + random.choice(["=", "<>", "<", ">", "<=", ">=", "><", "<<", ">>", "~=", "~<>"]) + value()
        if random.random() < 0.2:
            return "NOT " + expression(depth - 1)
        return "(%s %s %s)" % (expression(depth - 1), random.choice(["AND", "OR", "XOR", "EQV", "IMP"]), expression(depth - 1))

    decided = sound = 0
    for _ in range(3000):
        condition = expression(3)
        answer = evaluate(condition, known)
        if answer == "unknown":
            continue
        decided += 1
        answers = {evaluate(condition, dict(known, U1=first, U2=second)) for first, second in itertools.product(domain, domain)}
        if answers == {answer}:
            sound += 1
        else:
            check(False, "%r is %s whatever U1 and U2 are" % (condition, answer), str(answers))
    check(sound == decided and decided > 500, "%d of 3000 conditions decided without U1 and U2, all rightly" % decided)

    # ---- the Windows a package gets --------------------------------------------
    def ask(conditions, told=(5, 0, 2195, 4), installed=0, product=1, any_windows=0):
        return driver.call("ask", *[str(number) for number in told], str(installed), str(product), str(any_windows),
                           *[wide(c) for c in conditions])

    xpsp3, w2k, xp = "5.1.2600.3", (5, 0, 2195, 4), (5, 1, 2600, 3)
    decisions = [
        ("no launch conditions", [], {}, "none"),
        ("takes Windows 2000", ["VersionNT>=500"], {}, "none"),
        ("Windows XP", ["VersionNT>=501"], {}, xpsp3),
        ("Windows XP, or to be removed", ["Installed OR VersionNT>=501"], {}, xpsp3),
        ("... and it is installed", ["Installed OR VersionNT>=501"], {"installed": 1}, "none"),
        ("the strict way, and it is installed", ["VersionNT>=501"], {"installed": 1}, xpsp3),
        ("Windows XP SP2, two conditions", ["VersionNT>=501", "VersionNT<>501 OR ServicePackLevel>=2"], {}, xpsp3),
        ("Windows XP before SP2", ["VersionNT=501 AND ServicePackLevel<2"], {}, "5.1.2600.1"),
        ("Windows Server 2003", ["VersionNT>501"], {}, "5.2.3790.2"),
        ("Windows Vista", ["VersionNT>=600"], {}, "6.0.6002.2"),
        ("Windows 7, nobody has asked for it", ["VersionNT>=601"], {}, "none"),
        ("Windows 7 or Windows XP", ["VersionNT>=601 OR VersionNT=501"], {}, xpsp3),
        ("Windows 7, a newer NT is asked for", ["VersionNT>=601"], {"any_windows": 1}, "6.1.7601.1"),
        ("Windows 8", ["VersionNT>601"], {"any_windows": 1}, "6.2.9200.0"),
        ("Windows 8.1 or 10, by the build", ["WindowsBuild>=9600"], {"any_windows": 1}, "6.3.9600.0"),
        ("no Windows Installer says that", ["VersionNT>=1000"], {"any_windows": 1}, "none"),
        ("a newer NT is asked for, Windows XP is enough", ["VersionNT>=501"], {"any_windows": 1}, xpsp3),
        ("a newer NT is asked for, Windows XP is told and enough", ["VersionNT>=501"], {"any_windows": 1, "told": xp}, "none"),
        ("a newer NT is asked for, Windows XP is told and not enough", ["VersionNT>=601"], {"any_windows": 1, "told": xp},
         "6.1.7601.1"),
        ("no 9x, and something else that is not known", ["NOT Version9X", "NETFRAMEWORK20"], {}, "none"),
        ("Windows XP and something else", ["VersionNT>=501", "NETFRAMEWORK20 OR Installed"], {}, xpsp3),
        ("Windows XP or something else", ["VersionNT>=501 OR SPECIAL"], {}, "none"),
        ("64 bits, which no Windows here has", ["VersionNT64"], {}, "none"),
        ("newer than anything there is", ["VersionNT>=700"], {}, "none"),
        ("that, and Windows XP", ["VersionNT>=700", "VersionNT>=501"], {}, xpsp3),
        ("two that no one Windows takes", ["VersionNT=501", "VersionNT=502"], {}, "none"),
        ("not understood", ["VersionNT >= ", "VersionNT>=501"], {}, xpsp3),
        ("Windows XP is told already", ["VersionNT>=501"], {"told": xp}, "none"),
        ("Windows 2000 alone, and Windows XP is told", ["VersionNT=500"], {"told": xp}, "5.0.2195.4"),
        ("Windows Vista, and Windows XP is told", ["VersionNT>=600"], {"told": xp}, "6.0.6002.2"),
        ("the file is another product's", ["VersionNT>=501"], {"product": 0}, "none"),
        ("the file is no package", ["VersionNT>=501"], {"product": 2}, "none"),
        ("a condition too long to ask", ["VersionNT>=501" + " " * 1100], {}, "none"),
    ]
    for what, conditions, circumstances, expected in decisions:
        answer = ask(conditions, **circumstances)
        check(answer == expected, "a package: " + what, "%s, expected %s" % (answer, expected))
    check(ask(["VersionNT>=501"], told=w2k) == xpsp3, "the same from Windows 2000 SP4 in so many words")
    return report()


if __name__ == "__main__":
    sys.exit(main())
