#!/usr/bin/env python3
"""
infmodels_hosttest.py -- verify ExSetup's choice of the models section of a driver's INF
(modules/exsetup/exsetup_infmodels.c) on the build host.

Windows 2000's setupapi reads the first section a line of [Manufacturer] names; Windows XP
reads the one decorated for the best fitting system ("Models.NTx86.5.1"). ExSetup writes the
latter's name in the place of the first, in the image of the file setupapi reads. This suite
checks

  * the text of an INF, byte for byte, for cases written by hand: every form of a system's
    name, quotation marks, comments, lines that go on, blanks, [Strings], sections that are
    empty or come twice, mistakes; as ANSI, as Unicode, and with two-byte characters whose
    second byte looks like a sign of the INF's own (Japanese);
  * the choice itself against a model of Windows XP's function (setupapi 5.1.2600.5512,
    GetDecoratedModelsSection), for thousands of lines made by chance;
  * what setupapi reads from the changed text, with a model of Windows 2000's reader
    (5.0.2195.6622): the chosen section's name and nothing else changed;
  * the compiled form (.PNF), built here the way Windows 2000's setupapi writes it, with the
    same lines;
  * that damaged texts and damaged compiled INFs are never read or written beyond their end
    (AddressSanitizer + UndefinedBehaviorSanitizer, 32-bit build);
  * optionally, real INFs: EXS_INF_SAMPLES names directories (separated by ':') of .INF and .PNF
    files, e.g. %SystemRoot%\\inf of a Windows 2000, where nothing may change.

Usage:  python3 test/host/infmodels_hosttest.py      (exit status 0 = all pass)
"""
import glob
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import HERE, ROOT, LineDriver, build_driver, check, report, temporary_path      # noqa: E402

EXSETUP_DIR = os.path.join(ROOT, "modules", "exsetup")
DRIVER = temporary_path("infmodels_hostdriver")

WORKSTATION, DOMAIN_CONTROLLER, SERVER = 1, 2, 3
WINDOWS_2000 = (5, 0, WORKSTATION, 0)
WINDOWS_2000_SERVER = (5, 0, SERVER, 0x10)
WINDOWS_XP = (5, 1, WORKSTATION, 0x100)
AS_INSTALLED = (WINDOWS_2000, WINDOWS_XP)           # the order ExSetup asks for
JAPANESE_LEAD_BYTES = "81-9f,e0-fc"


def systems_text(systems):
    return ",".join(".".join(str(number) for number in system) for system in systems)


def choose(driver, encoding, text, systems=AS_INSTALLED):
    """(needed, the text afterwards); a wrong answer of the driver ends up in the text."""
    if encoding == "unicode":
        raw = text.encode("utf-16-le")
    elif encoding == JAPANESE_LEAD_BYTES:
        raw = text.encode("cp932")
    else:
        raw = text.encode("latin1")
    reply = driver.call("text", encoding, systems_text(systems), raw)
    needed, _, rest = reply.partition(" ")
    if needed not in ("0", "1"):
        return None, reply
    after = b"" if rest == "-" else bytes.fromhex(rest)
    return needed == "1", after.decode({"unicode": "utf-16-le", JAPANESE_LEAD_BYTES: "cp932"}.get(encoding, "latin1"))


# --------------------------------------------------------------------------
# Windows XP's choice, as its code makes it.
# --------------------------------------------------------------------------
def number(text):
    """pAToI: the number, or None."""
    negative, text = text[:1] == "-", text[1:] if text[:1] in ("-", "+") else text
    if text[:2].lower() == "0x":
        digits = text[2:]
        if len(digits) > 8 or any(c not in "0123456789abcdefABCDEF" for c in digits):
            return None
        value = int(digits, 16) if digits else 0
    else:
        if any(c not in "0123456789" for c in text):
            return None
        value = int(text) if text else 0
        if value > 0x7FFFFFFF:
            return None
    value = -value if negative else value
    return value - (1 << 32) if value > 0x7FFFFFFF else value


def read_system(text):
    """(major, minor, product type, suites, exactness), or None."""
    platform, *numbers = text.split(".")
    if platform.lower() == "ntx86":
        exactness = 4
    elif platform.lower() == "nt":
        exactness = 0
    else:
        return None
    if len(numbers) > 4:
        return None
    values = [number(part) for part in numbers]
    for value, most in zip(values, (0x7FFFFFFF, 0x7FFFFFFF, 0xFF, 0xFFFF)):
        if value is None or value < 0 or value > most:
            return None
    major, minor, product_type, suites = (values + [0] * 4)[:4]
    if minor != 0 and major == 0:
        return None
    return major, minor, product_type, suites, exactness | (2 if product_type else 0) | (1 if suites else 0)


def windows_xp_choice(fields, system):
    """GetDecoratedModelsSection: the field it takes, or None."""
    best, chosen = (0, 0, 0), None
    for field in fields:
        named = read_system(field)
        if named is None:
            continue
        major, minor, product_type, suites, exactness = named
        if major and (system[0], system[1]) < (major, minor):
            continue
        if product_type and product_type != system[2]:
            continue
        if suites & system[3] != suites:
            continue
        if major > best[0] or (major == best[0] and (minor > best[1] or (minor == best[1] and exactness >= best[2]))):
            best, chosen = (major, minor, exactness), field
    return chosen


def expected_choice(models, fields, sections, systems=AS_INSTALLED):
    """What ExSetup is to read: `sections` maps the lower-case names of the INF's sections to their line counts."""
    if sections.get(models.lower(), 0):
        return None
    for system in systems:
        field = windows_xp_choice(fields, system)
        if field is not None and sections.get((models + "." + field).lower(), 0):
            return models + "." + field
    return None


# --------------------------------------------------------------------------
# Windows 2000's reader of an INF's text.
# --------------------------------------------------------------------------
BLANKS = " \t\v\f\r\0\xa0\u3000"


def read_field(text, at, is_key):
    kept, stored, quoted, backslash = 0, [], False, None
    while at < len(text):
        c = text[at]
        if c == "\n" or (c == ";" and not quoted):
            if backslash is None or backslash < kept:
                break
            del stored[kept:]
            at = text.find("\n", at) + 1 or len(text)
            while at < len(text) and text[at] != "\n" and text[at] in BLANKS:
                at += 1
            backslash = None
            continue
        if c == "\r":
            at += 1
            continue
        if c == '"':
            at += 1
            if not quoted:
                quoted = True
                continue
            if at >= len(text) or text[at] != '"':
                quoted = False
                continue
        elif not quoted and (c == "," or (c == "=" and is_key)):
            break
        elif c == "\\" and not quoted:
            backslash = len(stored)
        stored.append(" " if c == "\0" else c)
        if quoted or (c != "\\" and c not in BLANKS):
            kept = len(stored)
        at += 1
    return "".join(stored[:kept]), at


def read_inf(text):
    """[(section, [[key or None, field 1, field 2, ...], ...]), ...] as setupapi would read it."""
    text = text.split("\x1a")[0]
    sections, at = [], 0
    while True:
        while at < len(text) and text[at] != "\n" and text[at] in BLANKS:
            at += 1
        if at >= len(text):
            break
        if text[at] in "\n;":
            at = text.find("\n", at) + 1 or len(text)
            continue
        if text[at] == "[":
            end = min(i for i in (text.find("]", at), text.find("\n", at), len(text)) if i >= 0)
            sections.append((text[at + 1:end], []))
            at = text.find("\n", at) + 1 or len(text)
            continue
        fields, is_key = [], True
        while True:
            field, at = read_field(text, at, is_key)
            fields.append(field)
            more = at < len(text) and text[at] in ",="
            if is_key and not (more and text[at] == "="):
                fields.insert(0, None)
            is_key = False
            if not more:
                break
            at += 1
            while at < len(text) and text[at] != "\n" and text[at] in BLANKS:
                at += 1
        at = text.find("\n", at) + 1 or len(text)
        if sections:
            sections[-1][1].append(fields)
    return sections


def line_counts(sections):
    counts = {}
    for name, lines in sections:
        counts[name.lower()] = counts.get(name.lower(), 0) + len(lines)
    return counts


# --------------------------------------------------------------------------
# Cases written by hand: the manufacturer's line, what becomes of it, the other sections.
# --------------------------------------------------------------------------
DEVICE = "%Device%=Install,USB\\VID_0001&PID_0002\r\n"


def section(name, lines=DEVICE):
    return "[%s]\r\n%s" % (name, lines)


TEXT_CASES = [
    # the systems' names
    ("%M%=Echo,NTx86", "%M%=Echo.NTx86", section("Echo.NTx86")),
    ("%M%=Echo,NT", "%M%=Echo.NT", section("Echo.NT")),
    ("%M%=Echo,ntx86", "%M%=Echo.ntx86", section("echo.NTX86")),
    ("%M%=Echo,NTx86.5", "%M%=Echo.NTx86.5", section("Echo.NTx86.5")),
    ("%M%=Echo,NTx86.5.0", "%M%=Echo.NTx86.5.0", section("Echo.NTx86.5.0")),
    ("%M%=Echo,NTx86.5.1", "%M%=Echo.NTx86.5.1", section("Echo.NTx86.5.1")),
    ("%M%=Echo,NTx86.5.1.1", "%M%=Echo.NTx86.5.1.1", section("Echo.NTx86.5.1.1")),
    ("%M%=Echo,NTx86.5.1.0x00000001", "%M%=Echo.NTx86.5.1.0x00000001", section("Echo.NTx86.5.1.0x00000001")),
    ("%M%=Echo,NTx86.5.1.1.0x100", "%M%=Echo.NTx86.5.1.1.0x100", section("Echo.NTx86.5.1.1.0x100")),
    ("%M%=Echo,NTx86...1", "%M%=Echo.NTx86...1", section("Echo.NTx86...1")),
    ("%M%=Echo,NTx86.5.1.3", None, section("Echo.NTx86.5.1.3")),            # a server's
    ("%M%=Echo,NTx86.5.1.1.0x200", None, section("Echo.NTx86.5.1.1.0x200")),  # the Home Edition's
    ("%M%=Echo,NTx86.5.2", None, section("Echo.NTx86.5.2")),
    ("%M%=Echo,NTx86.6.0", None, section("Echo.NTx86.6.0")),
    ("%M%=Echo,NTx86.0.1", None, section("Echo.NTx86.0.1")),
    ("%M%=Echo,NTx86.five", None, section("Echo.NTx86.five")),
    ("%M%=Echo,NTx86.5.1.1.0x100.1", None, section("Echo.NTx86.5.1.1.0x100.1")),
    ("%M%=Echo,NTamd64", None, section("Echo.NTamd64")),
    ("%M%=Echo,NTia64,NTamd64", None, section("Echo.NTia64") + section("Echo.NTamd64")),
    ("%M%=Echo,NTx", None, section("Echo.NTx")),
    ("%M%=Echo", None, section("Echo")),
    ("%M%=Echo", None, ""),
    ("%M%=Echo,", None, section("Echo.")),
    # which of several
    ("%M%=Echo,NTx86,NTamd64", "%M%=Echo.NTx86,NTamd64", section("Echo.NTx86") + section("Echo.NTamd64")),
    ("%M%=Echo,NTamd64,NTx86", "%M%=Echo.NTx86        ", section("Echo.NTamd64") + section("Echo.NTx86")),
    ("%M%=Echo,NTx86,NTx86.5.1", "%M%=Echo.NTx86,NTx86.5.1", section("Echo.NTx86") + section("Echo.NTx86.5.1")),
    ("%M%=Echo,NTx86,NTx86.5.1", "%M%=Echo.NTx86.5.1      ", section("Echo.NTx86", "") + section("Echo.NTx86.5.1")),
    ("%M%=Echo,NTx86,NTx86.5.1", "%M%=Echo.NTx86.5.1      ", section("Echo.NTx86.5.1")),
    ("%M%=Echo,NTx86.5.1,NT.5.1", "%M%=Echo.NTx86.5.1,NT.5.1", section("Echo.NTx86.5.1") + section("Echo.NT.5.1")),
    ("%M%=Echo,NT.5.1,NTx86.5.1", "%M%=Echo.NTx86.5.1       ", section("Echo.NTx86.5.1") + section("Echo.NT.5.1")),
    # a driver for Windows 2000 stays
    ("%M%=Echo,NTx86", None, section("Echo") + section("Echo.NTx86")),
    ("%M%=Echo,NTx86.5.1", None, section("ECHO") + section("Echo.NTx86.5.1")),
    ("%M%=Echo,NTx86", "%M%=Echo.NTx86", section("Echo", "") + section("Echo.NTx86")),
    ("%M%=Echo,NTx86", "%M%=Echo.NTx86", section("Echo", "; nothing for Windows 2000\r\n\r\n") + section("Echo.NTx86")),
    ("%M%=Echo,NTx86", None, section("Echo", "") + section("Echo.NTx86") + section("echo")),        # comes twice
    ("%M%=Echo,NTx86", None, section("Echo.NTx86", "")),
    ("%M%=Echo,NTx86", None, ""),
    # quotation marks, blanks, comments
    ("%M% = Echo , NTx86 ; the maker", "%M% = Echo.NTx86   ; the maker", section("Echo.NTx86")),
    ("%M%=\tEcho,\tNTx86\t", "%M%=\tEcho.NTx86 \t", section("Echo.NTx86")),
    ('"My, maker"=Echo,NTx86', '"My, maker"=Echo.NTx86', section("Echo.NTx86")),
    ('"A=B;C"="My Echo",NTx86', '"A=B;C"="My Echo.NTx86"', section("My Echo.NTx86")),
    ('%M%="Echo","NTx86"', '%M%="Echo.NTx86"  ', section("Echo.NTx86")),
    ('%M%=My" Ec"ho,NTx86', '%M%="My Echo.NTx86"', section("My Echo.NTx86")),
    ('%M%="A ""B"" C",NTx86', '%M%="A ""B"" C.NTx86"', section('A "B" C.NTx86')),
    ("%M%=My Echo,NTx86", "%M%=My Echo.NTx86", section("My Echo.NTx86")),
    # a line that goes on
    ("%M%=Echo,\\\r\n  NTx86", "%M%=Echo.NTx86" + " " * 5, section("Echo.NTx86")),
    ("%M%=Echo, \\ ; to be continued\r\n  NTamd64, \\\r\n\tNTx86", "%M%=Echo.NTx86" + " " * 37, section("Echo.NTx86")),
    ("%M%=\\\r\nEcho,NTx86", "%M%=Echo.NTx86   ", section("Echo.NTx86")),
    # names put together from strings
    ("%M%=%S%,NTx86", "%M%=%S%.NTx86", section("Echo.NTx86") + '[Strings]\r\nM="Maker"\r\nS="Echo"\r\n'),
    ("%M%=%S%,NTx86", None, section("Echo") + section("Echo.NTx86") + '[Strings]\r\ns=Echo\r\n'),
    ("%M%=My%S%s,NTx86", "%M%=My%S%s.NTx86", section("MyEchos.NTx86") + '[Strings]\r\nS = Echo ; its name\r\n'),
    ("%M%=100%%,NTx86", "%M%=100%%.NTx86", section("100%.NTx86")),
    ("%M%=%T%,NTx86", "%M%=%T%.NTx86", section("%T%.NTx86") + "[Strings]\r\nS=Echo\r\n"),
    ("%M%=50%,NTx86", "%M%=50%.NTx86", section("50%.NTx86")),
    # lines without a maker's name are not read by Windows 2000
    ("Echo,NTx86", None, section("Echo.NTx86")),
    ("Echo", None, section("Echo")),
    ("%M%=,NTx86", None, section(".NTx86")),
]


def check_text_cases(driver):
    for line, expected, others in TEXT_CASES:
        for before, after in (("[Version]\r\nSignature=\"$Windows NT$\"\r\n[Manufacturer]\r\n", "\r\n" + others),
                              (others + "[manufacturer] ; the makers\r\n\r\n ; one\r\n  ", "\r\n"),
                              ("[Manufacturer]\n", "\n" + others.replace("\r\n", "\n"))):
            text = before + line + after
            wanted = before + (expected or line) + after
            for encoding in ("ansi", "unicode", JAPANESE_LEAD_BYTES):
                needed, got = choose(driver, encoding, text)
                check(needed == (expected is not None) and got == wanted, "%s: %r" % (encoding, line), "got %r" % got)


def check_text_details(driver):
    # every maker's line for itself
    text = ("[Manufacturer]\r\n%A%=One,NTx86\r\n%B%=Two,NTx86\r\n%C%=Three,NTx86.5.1\r\n%D%=Four,NTx86\r\n" +
            section("One.NTx86") + section("Two") + section("Two.NTx86") + section("Three.NTx86.5.1"))
    needed, got = choose(driver, "ansi", text)
    check(needed and got == text.replace("One,NTx86\r", "One.NTx86\r").replace("Three,", "Three."), "several makers", got)
    # [Manufacturer] may come twice, and what only looks like it is no such section
    text = "[Manufacturers]\r\n%A%=One,NTx86\r\n[Manufacturer]\r\n[Manufacturer]\r\n%A%=One,NTx86\r\n" + section("One.NTx86")
    needed, got = choose(driver, "ansi", text)
    check(needed and got == "[Manufacturers]\r\n%A%=One,NTx86\r\n" + text[32:].replace("One,", "One."), "a second [Manufacturer]", got)
    # a section's header inside a line that goes on, or in a comment, is none
    for hidden in ("x=1,\\\r\n[Echo]\r\n", "; [Echo]\r\ny=2\r\n"):
        text = "[Manufacturer]\r\n%A%=Echo,NTx86\r\n[Other]\r\n" + hidden + "z=3\r\n" + section("Echo.NTx86")
        needed, got = choose(driver, "ansi", text)
        check(needed and "Echo.NTx86\r\n[Other]" in got, "no header: %r" % hidden, got)
    # behind the end-of-file character nothing is read
    text = "[Manufacturer]\r\n%A%=Echo,NTx86\r\n\x1a" + section("Echo.NTx86")
    needed, got = choose(driver, "ansi", text)
    check(not needed and got == text, "the end-of-file character", got)
    # the last line without an end, a header without its bracket, nothing at all
    for text in ("[Echo.NTx86]\r\na=b\r\n[Manufacturer]\r\n%A%=Echo,NTx86", "", "[", "[Manufacturer", "[Manufacturer]",
                 "[Manufacturer]\r\n%A%=", "[Manufacturer]\r\n%A%=Echo,", "\"", "\\", "[Manufacturer]\r\n\\"):
        needed, got = choose(driver, "ansi", text)
        check(got is not None and len(got) == len(text) and needed == text.endswith("Echo,NTx86"), "the end: %r" % text, got)
    # Japanese: the second byte of these characters is a backslash, a bracket, a vertical line
    for name in ("表", "\u30dd\u30fc\u30bd", "芸", "構造-"):
        text = "[Manufacturer]\r\n%s=%s,NTx86\r\n%s=%s\\\r\n,NTx86\r\n" % (name, name, name, name) + section(name + ".NTx86")
        needed, got = choose(driver, JAPANESE_LEAD_BYTES, text)
        check(needed and got == text.replace(name + ",NTx86", name + ".NTx86").replace(name + "\\\r\n,NTx86", name + ".NTx86   "),
              "two-byte characters: %s" % name, got)
    # a name that is too long for a section
    long_name = "E" * 300
    needed, got = choose(driver, "ansi", "[Manufacturer]\r\n%%A%%=%s,NTx86\r\n" % long_name + section(long_name + ".NTx86"))
    check(not needed, "a name that is too long")
    long_name = "E" * 249
    needed, got = choose(driver, "ansi", "[Manufacturer]\r\n%%A%%=%s,NTx86\r\n" % long_name + section(long_name + ".NTx86"))
    check(needed, "the longest name")
    # a server of Windows 2000 takes the server's section, then the workstation's of Windows XP
    for line, others, wanted in (("Echo,NTx86.5.0.3,NTx86.5.0.1", section("Echo.NTx86.5.0.3") + section("Echo.NTx86.5.0.1"), "Echo.NTx86.5.0.3"),
                                 ("Echo,NTx86.5.1.1", section("Echo.NTx86.5.1.1"), "Echo.NTx86.5.1.1")):
        text = "[Manufacturer]\r\n%A%=" + line + "\r\n" + others
        needed, got = choose(driver, "ansi", text, (WINDOWS_2000_SERVER, WINDOWS_XP))
        check(needed and "%A%=" + wanted in got, "a server: " + line, got)


# --------------------------------------------------------------------------
# Lines made by chance, against the models.
# --------------------------------------------------------------------------
def random_system(chance):
    if chance.random() < 0.15:
        return chance.choice(("NTamd64", "NTia64", "NTx86a", "Win", "NTx86.5.1.", "NT.", "NTx86.-1", "NTx86.99999999999", "NTx86.+5.1", ""))
    text = chance.choice(("NT", "NTx86", "ntx86", "NTX86", "nt"))
    for most in range(chance.randrange(5)):
        text += "." + chance.choice(("", "0", "1", "2", "3", "4", "5", "5", "5", "6", "0x1", "0x5", "0x100", "0x00000001", "256", "0x10000", "x"))
    return text


def random_lines(chance, count):
    """(models, fields, sections with their line counts) by chance."""
    for _ in range(count):
        models = chance.choice(("Echo", "My Echo", "echo.sys", "E", "Echo-2"))
        fields = [random_system(chance) for _ in range(chance.randrange(1, 7))]
        sections = {}
        for field in [None] + fields:
            if chance.random() < (0.15 if field is None else 0.6):
                sections[models if field is None else models + "." + field] = chance.choice((0, 1, 1, 2))
        yield models, fields, sections


def write_inf(chance, models, fields, sections):
    gaps = lambda: chance.choice(("", "", "", " ", "\t", " \\\r\n "))         # noqa: E731
    quote = lambda text: '"%s"' % text if chance.random() < 0.3 else text       # noqa: E731
    line = "%M%" + chance.choice(("=", " = ")) + quote(models) + "".join(gaps() + "," + gaps() + quote(field) for field in fields)
    parts = ["[Manufacturer]\r\n" + line + chance.choice(("", " ", " ; note")) + "\r\n"]
    for name, count in sections.items():
        parts.append("[%s]\r\n" % chance.choice((name, name.upper(), name.lower())) + "%D%=I,ID\r\n" * count)
    chance.shuffle(parts)
    return "[Version]\r\nSignature=$CHICAGO$\r\n" + "".join(parts)


def check_by_chance(driver, count=6000):
    chance = random.Random(2000)
    for models, fields, sections in random_lines(chance, count):
        text = write_inf(chance, models, fields, sections)
        before = read_inf(text)
        line = next(lines for name, lines in before if name == "Manufacturer")[0]
        wanted = expected_choice(line[1], line[2:], line_counts(before))
        needed, got = choose(driver, chance.choice(("ansi", "unicode", JAPANESE_LEAD_BYTES)), text)
        after = read_inf(got)
        read = next(lines for name, lines in after if name == "Manufacturer")[0]
        rest = lambda inf: [part for part in inf if part[0] != "Manufacturer"]  # noqa: E731
        check(needed == (wanted is not None) and len(got) == len(text) and rest(after) == rest(before) and read[0] == line[0] and
              read[1] == (wanted or line[1]), "by chance: %r" % text, "wanted %r, got %r" % (wanted, got))


# --------------------------------------------------------------------------
# The compiled INF, as Windows 2000's setupapi writes it.
# --------------------------------------------------------------------------
HEADER = struct.Struct("<BBHIIHHIIIIIIIIIIIIIIIHHII")
HASH_BUCKETS = 509


def compile_inf(sections):
    """A .PNF of [(section, [[key or None, field 1, ...], ...]), ...]."""
    strings, numbers = bytearray(b"\xff" * 4 * HASH_BUCKETS), {}

    def number_of(text):
        if text not in numbers:
            numbers[text] = len(strings)
            strings.extend(struct.pack("<i", -1) + text.encode("utf-16-le") + b"\0\0")
            strings.extend(b"\0" * (-len(strings) % 4))
        return numbers[text]

    section_block, line_block, value_block = bytearray(), bytearray(), []
    for name, lines in sections:
        section_block += struct.pack("<III", number_of(name.lower()), len(lines), len(line_block) // 8)
        for key, *fields in lines:
            values = [number_of(key.lower()), number_of(key)] if key is not None else []
            values += [number_of(field) for field in fields]
            line_block += struct.pack("<HHI", len(values), 3 if key is not None else (2 if len(fields) == 1 else 0), len(value_block))
            value_block += values
    values = b"".join(struct.pack("<I", value) for value in value_block)
    windows = "C:\\WINNT\0".encode("utf-16-le") + b"\0\0"
    at, offsets = HEADER.size, []
    for block in (windows, strings, section_block, line_block, values):
        at += -at % 4
        offsets.append(at)
        at += len(block)
    header = HEADER.pack(1, 1, 2, 3, 0, 0, 0, 0, 0, 0, 0, offsets[1], len(strings), len(sections), offsets[2], len(section_block),
                         offsets[3], len(line_block), offsets[4], len(values), offsets[0], 0, HASH_BUCKETS, 0x409, 0, 0)
    file = bytearray(header)
    for offset, block in zip(offsets, (windows, strings, section_block, line_block, values)):
        file += b"\0" * (offset - len(file)) + block
    return bytes(file), offsets


def first_models(file, offsets):
    """Field 1 of the first line of the first section, read as setupapi reads it."""
    _, _, first_line = struct.unpack_from("<III", file, offsets[2])
    count, flags, first_value = struct.unpack_from("<HHI", file, offsets[3] + 8 * first_line)
    at = offsets[1] + struct.unpack_from("<I", file, offsets[4] + 4 * (first_value + 2))[0] + 4
    end = at
    while file[end:end + 2] != b"\0\0":
        end += 2
    return file[at:end].decode("utf-16-le")


def choose_compiled(driver, file, systems=AS_INSTALLED):
    reply = driver.call("compiled", systems_text(systems), file)
    needed, _, rest = reply.partition(" ")
    return (needed == "1", bytes.fromhex(rest)) if needed in ("0", "1") else (None, reply)


def check_compiled(driver, count=3000):
    chance = random.Random(5)
    for models, fields, sections in random_lines(chance, count):
        listed = [("Manufacturer", [["%M%", models] + fields])] + [(name, [["%D%", "I", "ID"]] * lines) for name, lines in sections.items()]
        file, offsets = compile_inf(listed)
        wanted = expected_choice(models, fields, line_counts([(name, [None] * lines) for name, lines in sections.items()]))
        needed, got = choose_compiled(driver, file)
        check(needed == (wanted is not None) and needed is not None and len(got) == len(file) and
              first_models(got, offsets).lower() == (wanted or models).lower() and
              sum(a != b for a, b in zip(file, got)) <= 4, "compiled: %r %r %r" % (models, fields, sections), "wanted %r" % wanted)
    # lines without a key, or with nothing but a name, stay
    for line in ([None, "Echo", "NTx86"], [None, "Echo"], ["%M%", "Echo"]):
        file, _ = compile_inf([("Manufacturer", [line]), ("Echo.NTx86", [["a", "b"]])])
        check(choose_compiled(driver, file) == (False, file), "compiled, left alone: %r" % line)
    # another version of the format
    file, _ = compile_inf([("Manufacturer", [["%M%", "Echo", "NTx86"]]), ("Echo.NTx86", [["a", "b"]])])
    check(choose_compiled(driver, file)[0] is True, "compiled: the first version")
    for changed in (b"\x01\x02" + file[2:], b"\x03\x01" + file[2:], file[:4] + b"\x02" + file[5:], file[:60]):
        check(choose_compiled(driver, changed) == (False, changed), "compiled: not this format")


def check_damaged(driver, count=6000):
    """Nothing but an answer is asked for: the sanitizers watch."""
    chance = random.Random(7)
    lines = list(random_lines(chance, 60))
    texts = [write_inf(chance, *line) for line in lines]
    files = [compile_inf([("Manufacturer", [["%M%", models] + fields])] + [(name, [["%D%", "I"]] * n) for name, n in sections.items()])[0]
             for models, fields, sections in lines]
    signs = '[]",;=\\%\r\n \t\0\x1a.NTx865Echo'
    for index in range(count):
        if index % 2:
            text = list(chance.choice(texts))
            for _ in range(chance.randrange(1, 12)):
                at = chance.randrange(len(text))
                if chance.random() < 0.5:
                    text[at] = chance.choice(signs)
                else:
                    del text[at:at + chance.randrange(1, 9)]
            text = "".join(text)[:chance.choice((len(text), chance.randrange(len(text) + 1)))]
            needed, got = choose(driver, chance.choice(("ansi", "unicode", JAPANESE_LEAD_BYTES)), text)
            check(needed is not None and len(got) == len(text), "a damaged text: %r" % text, got)
        else:
            file = bytearray(chance.choice(files))
            for _ in range(chance.randrange(1, 6)):
                at = chance.choice((chance.randrange(0x58), chance.randrange(len(file))))
                file[at] = chance.choice((0, 1, 4, 0x7F, 0x80, 0xFF, chance.randrange(256)))
            if chance.random() < 0.2:
                del file[chance.randrange(len(file)):]
            needed, got = choose_compiled(driver, bytes(file))
            check(needed is not None and len(got) == len(file), "a damaged compiled INF", got if needed is None else "")


def check_samples(driver):
    """INFs of a real Windows 2000: they name no systems, and stay as they are."""
    for directory in filter(None, os.environ.get("EXS_INF_SAMPLES", "").split(":")):
        for path in sorted(glob.glob(os.path.join(directory, "*"))):
            with open(path, "rb") as sample:
                raw = sample.read()
            if path.lower().endswith(".pnf"):
                needed, got = choose_compiled(driver, raw)
            elif path.lower().endswith(".inf"):
                encoding, mark = ("unicode", 2) if raw[:2] == b"\xff\xfe" else ("ansi", 0)
                reply = driver.call("text", encoding, systems_text(AS_INSTALLED), raw[mark:])
                needed, got = reply[:2] == "1 ", raw[:mark] + (bytes.fromhex(reply[2:]) if reply[2:] != "-" else b"")
            else:
                continue
            check(needed is False and got == raw, "a file of Windows 2000: " + os.path.basename(path))


def main():
    build_driver(DRIVER, [os.path.join(HERE, "infmodels_hostdriver.c"), os.path.join(EXSETUP_DIR, "exsetup_infmodels.c")],
                 include_dirs=[EXSETUP_DIR], target_32bit=True, extra_flags=("-fshort-wchar",))
    driver = LineDriver(DRIVER)
    check_text_cases(driver)
    check_text_details(driver)
    check_by_chance(driver)
    check_compiled(driver)
    check_damaged(driver)
    check_samples(driver)
    return report()


if __name__ == "__main__":
    sys.exit(main())
