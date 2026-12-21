#!/usr/bin/env python3
"""
exnls_hosttest.py -- verify ExNls.dll (modules/exnls/), Windows XP's invariant
locale for Windows 2000, on the build host.

The module's sources are compiled 32-bit (the i386 Windows 2000 data model)
under AddressSanitizer + UndefinedBehaviorSanitizer with
test/host/exnls_hostdriver.c, which stands in for kernel32/ntdll and for the
genuine Windows 2000 locale routines behind kernel32's aliases (recording
fakes: the suite sees exactly what ExNls asked Windows 2000 for).

What is checked:
  * every answer ExNls gives from its own data -- GetLocaleInfoW/A for every
    locale type, LOCALE_RETURN_NUMBER, the size query and short buffers,
    LOCALE_USE_CP_ACP, LOCALE_FONTSIGNATURE; GetCalendarInfoW/A; IsValidLocale;
    the date, time and calendar enumerations -- equals Windows XP SP3's record
    in test/nlsinvariant_xp.h, value for value (the same canonical text the
    on-target test test/nlsinvarianttest.c compares);
  * what ExNls hands the genuine routines for the invariant locale: sorting,
    case mapping and character types as English (0x0409) with every other
    argument untouched, LCMapString's flags (linguistic casing included)
    exactly as given; the invariant formats and the English locale
    for numbers, currency, dates and times, with Windows XP's flag rules
    (refused requests never reach Windows 2000); the user's two-digit-year
    setting read for English's Gregorian calendar;
  * the ANSI forms: code page 1252, or CP_ACP with LOCALE_USE_CP_ACP, the
    buffer contract (size query in bytes, ERROR_INSUFFICIENT_BUFFER), a result
    longer than the internal buffer, "now" taken once for a NULL date;
  * every other locale passes through untouched -- arguments, result and last
    error -- for all 30 functions;
  * resolution: through kernel32's ordinal-only aliases, through the names of
    a kernel32 that does not forward them, never through a forwarder that
    leads back into ExNls (those calls fail with ERROR_PROC_NOT_FOUND instead
    of recursing), and on the first call when DllMain has not run yet;
  * IsValidLocale(LCID_INSTALLED) reads the registry as Windows XP does, and
    closes every key it opens;
  * no allocation leaks (the driver counts HeapAlloc/HeapFree, and
    LeakSanitizer runs).

Usage:  python3 test/host/exnls_hosttest.py      (exit status 0 = all pass)
"""
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, HERE, build_driver, check, report, source_files, temporary_path  # noqa: E402

DRIVER = temporary_path("exnls_hostdriver")
REFERENCE_HEADER = os.path.join(ROOT, "test", "nlsinvariant_xp.h")

INVARIANT = "7f"
ENGLISH = "409"
ERROR_INVALID_FLAGS = 1004
ERROR_INVALID_PARAMETER = 87
ERROR_PROC_NOT_FOUND = 127

# Native routine numbers (EXNLS_NATIVE_ROUTINE).
(N_CMPW, N_CMPA, N_MAPW, N_MAPA, N_GLIW, N_GLIA, N_VALID, N_GSTEXA, N_GSTA, N_NUMW, N_NUMA, N_CURW, N_CURA,
 N_DATEW, N_DATEA, N_TIMEW, N_TIMEA, N_CALW, N_CALA, N_EDATEW, N_EDATEA, N_EDATEEXW, N_EDATEEXA, N_ETIMEW,
 N_ETIMEA, N_ECALW, N_ECALA, N_ECALEXW, N_ECALEXA, N_GSTEXW) = range(30)


def build():
    build_driver(DRIVER, [os.path.join(HERE, "exnls_hostdriver.c")] + source_files("modules", "exnls"),
                 include_dirs=[os.path.join(ROOT, "modules", "exnls")], target_32bit=True,
                 # -fshort-wchar: L"..." literals are UTF-16, as they are on Windows.
                 extra_flags=["-fshort-wchar", "-Wno-unused-function"])


class Driver:
    def __init__(self, mode):
        environment = dict(os.environ)
        environment["ASAN_OPTIONS"] = ":".join(filter(None, [environment.get("ASAN_OPTIONS", ""), "detect_leaks=1"]))
        self.process = subprocess.Popen([DRIVER, mode], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                        bufsize=1, env=environment)

    def __call__(self, *tokens):
        line = " ".join(str(token) for token in tokens)
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()
        reply = self.process.stdout.readline().strip()
        if not reply:
            raise RuntimeError("driver died on: " + line)
        return reply

    def close(self):
        self.process.stdin.close()
        status = self.process.wait()
        check(status == 0, "driver exits cleanly (no leak, no sanitizer finding)", "status %d" % status)


def wide_hex(text):
    return "".join("%02x%02x" % (ord(c) & 0xFF, ord(c) >> 8) for c in text) if text else "="


def ansi_hex(data):
    return data.hex() if data else "="


def field(reply, name):
    match = re.search(r"(?:^| )" + re.escape(name) + r"=(\S*)", reply)
    return match.group(1) if match else None


def observation(reply):
    """The canonical part of a reply (what test/nlsinvariant_xp.h records)."""
    return re.split(r" (?:native|codepage|calendar|caltype|openkeys)=", reply)[0]


def load_reference():
    reference = {}
    pattern = re.compile(r'^\s*\{ "((?:[^"\\]|\\.)*)", "((?:[^"\\]|\\.)*)" \},$')
    with open(REFERENCE_HEADER) as header:
        for line in header:
            match = pattern.match(line)
            if match:
                reference[match.group(1)] = match.group(2).replace("\\\\", "\\").replace('\\"', '"')
    return reference


def locale_types():
    return list(range(1, 0x80)) + list(range(0x1000, 0x1020))


# The types Windows Vista added after Windows XP: for the invariant locale ExNls
# answers them as Windows Vista SP2 does (its locale.nls record of the
# invariant locale; LOCALE_SLANGDISPLAYNAME is Vista's fallback, the English
# language name under an English user interface). Windows XP's record says
# ERROR_INVALID_FLAGS for them, so they are checked against these values.
VISTA_INVARIANT_TYPES = {
    0x5C: "", 0x5D: "HH:mm:ss", 0x5E: "0409:00000409", 0x60: "Mo", 0x61: "Tu", 0x62: "We", 0x63: "Th",
    0x64: "Fr", 0x65: "Sa", 0x66: "Su", 0x67: "ivl", 0x68: "", 0x69: "NaN", 0x6A: "Infinity",
    0x6B: "-Infinity", 0x6C: "Latn;", 0x6D: "", 0x6E: "", 0x6F: "Invariant Language"}
VISTA_INVARIANT_CALENDAR_TYPES = {0x31: "Mo"}


def vista_reference(xp):
    """Windows XP's record with Vista's answers for the types Vista added."""
    reference = dict(xp)
    for t, text in VISTA_INVARIANT_TYPES.items():
        key, units = "%04X" % t, len(text) + 1
        reference["gliw:" + key] = "ret=%d val=%s" % (units, text)
        reference["gliw-nouser:" + key] = "ret=%d len=%d" % (units, units)
        reference["gliw-size:" + key] = "ret=%d" % units
        reference["gliw-num:" + key] = "ret=0 err=%d" % ERROR_INVALID_FLAGS
        reference["glia:" + key] = "ret=%d val=%s" % (units, text)
        reference["glia-acp:" + key] = "ret=%d len=%d" % (units, units)
    reference["glia-badtype:005C"] = "ret=1 val="
    for t, text in VISTA_INVARIANT_CALENDAR_TYPES.items():
        key = "%02X" % t
        reference["calw:" + key] = "ret=%d val=%s" % (len(text) + 1, text)
        reference["cala:" + key] = "ret=%d val=%s" % (len(text) + 1, text)
    return reference


# ---------------------------------------------------------------------------
# Answers from ExNls's own data, against Windows XP's record.
# ---------------------------------------------------------------------------
def check_locale_info(driver, xp):
    for t in locale_types():
        key = "%04X" % t
        reply = driver("glw", INVARIANT, "%x" % t, 512)
        check(observation(reply) == xp["gliw:" + key], "GetLocaleInfoW type %s" % key, reply + " / XP " + xp["gliw:" + key])
        check(field(reply, "native") == "none", "GetLocaleInfoW type %s needs no Windows 2000 routine" % key, reply)

        reply = driver("glw", INVARIANT, "%x" % (0x80000000 | t), 512)
        ret = int(field(reply, "ret"))
        mine = ("ret=%d len=%d" % (ret, ret)) if ret else observation(reply)
        check(mine == xp["gliw-nouser:" + key], "GetLocaleInfoW NOUSEROVERRIDE type %s" % key, reply)

        reply = driver("glw", INVARIANT, "%x" % t, 0, "null")
        check(observation(reply) == xp["gliw-size:" + key], "GetLocaleInfoW size query type %s" % key, reply)

        reply = driver("glw", INVARIANT, "%x" % (0x20000000 | t), 2)
        check(observation(reply) == xp["gliw-num:" + key], "GetLocaleInfoW RETURN_NUMBER type %s" % key,
              reply + " / XP " + xp["gliw-num:" + key])

        reply = driver("gla", INVARIANT, "%x" % t, 512)
        check(observation(reply) == xp["glia:" + key], "GetLocaleInfoA type %s" % key, reply + " / XP " + xp["glia:" + key])
        if int(field(reply, "ret")) and t != 0x58:
            check(field(reply, "codepage") == "1252", "GetLocaleInfoA type %s converts with code page 1252" % key, reply)

        reply = driver("gla", INVARIANT, "%x" % (0x40000000 | t), 512)
        ret = int(field(reply, "ret"))
        mine = ("ret=%d len=%d" % (ret, ret)) if ret else observation(reply)
        check(mine == xp["glia-acp:" + key], "GetLocaleInfoA USE_CP_ACP type %s (length)" % key, reply)
        if ret and t not in (0x58,):
            check(field(reply, "codepage") == "0", "GetLocaleInfoA USE_CP_ACP type %s converts with CP_ACP" % key, reply)

    # The edges recorded on XP: (key, command arguments).
    edges = [("gliw-short:0002", ("glw", INVARIANT, "2", 1)), ("gliw-exact:000E", ("glw", INVARIANT, "e", 2)),
             ("gliw-negative:000E", ("glw", INVARIANT, "e", -1)), ("gliw-nullbuffer:000E", ("glw", INVARIANT, "e", 5, "null")),
             ("glia-short:0002", ("gla", INVARIANT, "2", 1)), ("gliw-num-short:000B", ("glw", INVARIANT, "2000000b", 1)),
             ("glia-num:000B", ("gla", INVARIANT, "2000000b", 4)), ("glia-num-size:000B", ("gla", INVARIANT, "2000000b", 0, "null")),
             ("gliw-num-size:000B", ("glw", INVARIANT, "2000000b", 0, "null")), ("glia-size:0058", ("gla", INVARIANT, "58", 0, "null")),
             ("glia-short:0058", ("gla", INVARIANT, "58", 31)), ("gliw-short:0058", ("glw", INVARIANT, "58", 15)),
             ("glia-short1:0002", ("gla", INVARIANT, "2", 38)), ("glia-nullbuffer:0002", ("gla", INVARIANT, "2", 3, "null")),
             ("glia-badtype:005C", ("gla", INVARIANT, "5c", 512)), ("gliw-acp:0014", ("glw", INVARIANT, "40000014", 512))]
    for key, command in edges:
        reply = driver(*command)
        mine = observation(reply)
        if key == "glia-exact:0002":
            mine = "ret=%s" % field(reply, "ret")
        check(mine == xp[key], "edge %s" % key, reply + " / XP " + xp[key])
    reply = driver("gla", INVARIANT, "2", 39)
    check("ret=%s" % field(reply, "ret") == xp["glia-exact:0002"], "edge glia-exact:0002", reply)


def check_calendar_info(driver, xp):
    for t in range(1, 0x32):
        key = "%02X" % t
        reply = driver("gcw", INVARIANT, 1, "%x" % t, 512, 0)
        if t == 0x30:   # the user's setting, read through the genuine routine for English's Gregorian calendar
            check(observation(reply) == "ret=5 val=2049" and field(reply, "native") == str(N_CALW) and
                  field(reply, "locale") == ENGLISH and field(reply, "calendar") == "1" and field(reply, "caltype") == "30",
                  "GetCalendarInfoW CAL_ITWODIGITYEARMAX is the user's setting", reply)
        else:
            check(observation(reply) == xp["calw:" + key], "GetCalendarInfoW type %s" % key, reply + " / XP " + xp["calw:" + key])
        reply = driver("gcw", INVARIANT, 1, "%x" % (0x20000000 | t), 0, 1, "null")
        if t == 0x30:
            check(observation(reply) == "ret=2 num=2049", "GetCalendarInfoW RETURN_NUMBER CAL_ITWODIGITYEARMAX", reply)
        else:
            check(observation(reply) == xp["calw-num:" + key], "GetCalendarInfoW RETURN_NUMBER type %s" % key,
                  reply + " / XP " + xp["calw-num:" + key])
        reply = driver("gca", INVARIANT, 1, "%x" % t, 512, 0)
        if t == 0x30:
            check(observation(reply) == "ret=5 val=2049" and field(reply, "native") == str(N_CALA), "GetCalendarInfoA CAL_ITWODIGITYEARMAX", reply)
        else:
            check(observation(reply) == xp["cala:" + key], "GetCalendarInfoA type %s" % key, reply + " / XP " + xp["cala:" + key])
    for calendar in range(0, 13):
        if calendar == 1:
            continue
        reply = driver("gcw", INVARIANT, "%x" % calendar, 2, 512, 0)
        check(observation(reply) == xp["calw-calendar:%02X" % calendar], "GetCalendarInfoW calendar %d" % calendar, reply)
    edges = [("cala-num:01", ("gca", INVARIANT, 1, "20000001", 0, 1, "null")),
             ("calw-size:02", ("gcw", INVARIANT, 1, "2", 0, 0, "null")),
             ("calw-short:02", ("gcw", INVARIANT, 1, "2", 3, 0)),
             ("calw-num-withbuffer:01", ("gcw", INVARIANT, 1, "20000001", 512, 1)),
             ("calw-num-novalue:01", ("gcw", INVARIANT, 1, "20000001", 0, 0, "null")),
             ("calw-nouser:30", ("gcw", INVARIANT, 1, "80000030", 512, 0)),
             ("calw-acp:15", ("gcw", INVARIANT, 1, "40000015", 512, 0))]
    for key, command in edges:
        reply = driver(*command)
        check(observation(reply) == xp[key], "edge %s" % key, reply + " / XP " + xp[key])
    reply = driver("gca", INVARIANT, 1, "40000015", 512, 0)
    check(field(reply, "codepage") == "0", "GetCalendarInfoA CAL_USE_CP_ACP converts with CP_ACP", reply)


def check_validity(driver, xp):
    for flags in range(0, 5):
        reply = driver("valid", INVARIANT, "%x" % flags)
        check(observation(reply) == xp["isvalid:000007F%X" % flags], "IsValidLocale(0x7F, %d)" % flags, reply)
        check(field(reply, "native") == "none", "IsValidLocale(0x7F, %d) answers itself" % flags, reply)
    for locale in ("47f", "87f", "1007f", "409"):
        reply = driver("valid", locale, "2")
        check(field(reply, "ret") == "13" and field(reply, "native") == str(N_VALID) and field(reply, "locale") == locale
              and field(reply, "flags") == "2", "IsValidLocale(0x%s) is Windows 2000's own answer" % locale, reply)
    # LCID_INSTALLED reads Nls\Locale "0000007F" and the language group.
    cases = [
        ([], "0", "no value"),
        ([("locale", "0000007F", 1, "1"), ("groups", "1", 1, "1")], "1", "group 1 installed"),
        ([("locale", "0000007F", 1, "1"), ("groups", "1", 1, "0")], "0", "group 1 not installed"),
        ([("locale", "0000007F", 1, "0")], "0", "group 0"),
        ([("locale", "0000007F", 1, "0"), ("groups", "0", 1, "1")], "0", "group 0 is no group, even if 'installed'"),
        ([("locale", "0000007F", 1, "=")], "0", "empty value"),
        ([("locale", "0000007F", 1, "1g")], "0", "not hexadecimal"),
        ([("locale", "0000007F", 4, "1"), ("groups", "1", 1, "1")], "0", "not a string"),
        ([("alternate", "0000007F", 1, "b"), ("groups", "b", 1, "1")], "1", "alternate sort, group 11"),
        ([("locale", "0000007F", 1, "1"), ("groups", "1", 1, "11")], "0", "group value not exactly 1"),
    ]
    for values, expected, label in cases:
        driver("regclear")
        for where, name, value_type, data in values:
            driver("regset", where, name, value_type, data)
        reply = driver("valid", INVARIANT, "1")
        check(field(reply, "ret") == expected and field(reply, "openkeys") == "0",
              "IsValidLocale(0x7F, LCID_INSTALLED): %s" % label, reply)
    # LCID_INSTALLED | LCID_SUPPORTED together is refused, installed or not (Windows XP).
    driver("regclear")
    driver("regset", "locale", "0000007F", 1, "1")
    driver("regset", "groups", "1", 1, "1")
    check(field(driver("valid", INVARIANT, "1"), "ret") == "1", "IsValidLocale(0x7F, LCID_INSTALLED) with the group installed")
    for flags in ("3", "4", "5", "11"):
        reply = driver("valid", INVARIANT, flags)
        check(field(reply, "ret") == "0", "IsValidLocale(0x7F, 0x%s) refused even when installed" % flags, reply)
    driver("regclear")
    driver("regfailopen")
    reply = driver("valid", INVARIANT, "1")
    check(field(reply, "ret") == "0", "IsValidLocale(0x7F, LCID_INSTALLED): registry unreadable", reply)
    driver("regclear")


def check_enumerations(driver, xp):
    def compare(key, *command):
        reply = driver(*command)
        mine = re.split(r" (?:native|proc|codepage)=", reply)[0]
        check(mine == xp[key], "enumeration %s" % key, reply + " / XP " + xp[key])
        return reply

    for flags in ("1", "2", "8", "0"):
        compare("enumdate:%02X" % int(flags, 16), "enum", "datew", INVARIANT, flags)
        compare("enumdateex:%02X" % int(flags, 16), "enum", "dateexw", INVARIANT, flags)
    compare("enumtime:00", "enum", "timew", INVARIANT, "0")
    compare("enumtime-nouser", "enum", "timew", INVARIANT, "80000000")
    compare("enumtime-noseconds", "enum", "timew", INVARIANT, "2")
    for flags in ("4", "10", "3", "80000000", "5", "6", "c"):
        compare("enumdate-flags:%08X" % int(flags, 16), "enum", "datew", INVARIANT, flags)
    compare("enumdate-nullproc", "enum", "datew", INVARIANT, "1", "0", "nullproc")
    for caltype in ("1", "2", "5", "6", "2f", "3", "4", "7", "15", "21", "31", "20000002", "20000001"):
        compare("enumcal:%08X" % int(caltype, 16), "enum", "calw", INVARIANT, caltype, "ffffffff")
        compare("enumcalex:%08X" % int(caltype, 16), "enum", "calexw", INVARIANT, caltype, "ffffffff")
        compare("enumcal-gregorian:%08X" % int(caltype, 16), "enum", "calw", INVARIANT, caltype, "1")
    reply = driver("enum", "calw", INVARIANT, "30", "ffffffff")
    check(field(reply, "items") == "2049" and field(reply, "count") == "1",
          "EnumCalendarInfoW CAL_ITWODIGITYEARMAX enumerates the user's setting", reply)
    compare("enumcal-calendar2", "enum", "calw", INVARIANT, "2", "2")
    compare("enumcal-nullproc", "enum", "calw", INVARIANT, "2", "1", "nullproc")
    compare("enumdatea:02", "enum", "datea", INVARIANT, "2")
    compare("enumtimea:00", "enum", "timea", INVARIANT, "0")
    compare("enumcala:02", "enum", "cala", INVARIANT, "2", "ffffffff")
    compare("enumcalexa:06", "enum", "calexa", INVARIANT, "6", "ffffffff")
    compare("enumdateexa:08", "enum", "dateexa", INVARIANT, "8")
    reply = driver("enum", "datea", INVARIANT, "40000002")
    check(field(reply, "count") == "1" and field(reply, "codepage") == "0",
          "EnumDateFormatsA takes LOCALE_USE_CP_ACP (CP_ACP)", reply)
    reply = driver("enum", "datew", INVARIANT, "40000002")
    check(field(reply, "err") == str(ERROR_INVALID_FLAGS), "EnumDateFormatsW refuses LOCALE_USE_CP_ACP", reply)
    reply = driver("enum", "timea", INVARIANT, "40000000")
    check(field(reply, "count") == "1" and field(reply, "codepage") == "0", "EnumTimeFormatsA takes LOCALE_USE_CP_ACP", reply)
    driver("stopfirst", 1)
    reply = driver("enum", "calw", INVARIANT, "2", "ffffffff")
    check(field(reply, "ret") == "1" and field(reply, "count") == "1", "an enumeration stopped by its procedure succeeds", reply)
    driver("stopfirst", 0)


# ---------------------------------------------------------------------------
# What ExNls asks Windows 2000 for.
# ---------------------------------------------------------------------------
def check_sorting(driver):
    reply = driver("cmpw", INVARIANT, "1", wide_hex("KMS"), -1, wide_hex("kms"), -1)
    check(field(reply, "ret") == "2" and field(reply, "native") == str(N_CMPW) and field(reply, "locale") == ENGLISH
          and field(reply, "flags") == "1" and field(reply, "s1") == "KMS" and field(reply, "n1") == "-1"
          and field(reply, "n2") == "-1", "CompareStringW(0x7F) is a default-table (0x0409) comparison", reply)
    reply = driver("cmpw", INVARIANT, "1001", wide_hex("ab"), 2, wide_hex("ac"), 1)
    check(field(reply, "flags") == "1001" and field(reply, "n1") == "2" and field(reply, "n2") == "1",
          "CompareStringW(0x7F) keeps flags and counts", reply)
    reply = driver("cmpa", INVARIANT, "1", ansi_hex(b"mscoree.dll"), -1, ansi_hex(b"MSCOREE.DLL"), -1)
    check(field(reply, "ret") == "3" and field(reply, "locale") == ENGLISH and field(reply, "s1") == "mscoree.dll",
          "CompareStringA(0x7F) is a default-table comparison", reply)
    # LCMapString: every flag reaches the genuine routine untouched. Windows
    # 2000's LCMapString has Windows XP's flags, linguistic casing included,
    # with the same results and the same flag rules (both systems recorded for
    # every BMP code unit in eleven locales; see exnls_sorting.c), so ExNls
    # neither checks nor changes them: Windows 2000 answers, refusals included.
    for flags in ("100", "200", "400", "800", "1000200", "1000100", "1000400", "1000000", "1000300",
                  "1100000", "1000001", "1400200", "1000900", "10000000", "40000200", "0", "ffffffff"):
        for locale in (INVARIANT, ENGLISH, "41f", "42c", "999"):
            expected_locale = ENGLISH if locale == INVARIANT else locale
            reply = driver("mapw", locale, flags, wide_hex("abc"), 64)
            check(field(reply, "native") == str(N_MAPW) and field(reply, "ret") == "7"
                  and field(reply, "locale") == expected_locale and field(reply, "flags") == flags
                  and field(reply, "s1") == "abc" and field(reply, "n1") == "-1"
                  and field(reply, "size") == "64" and "buffer=same" in reply,
                  "LCMapStringW(0x%s, 0x%s) reaches Windows 2000 with its flags" % (locale, flags), reply)
            reply = driver("mapa", locale, flags, ansi_hex(b"abc"), 64)
            check(field(reply, "native") == str(N_MAPA) and field(reply, "ret") == "8"
                  and field(reply, "locale") == expected_locale and field(reply, "flags") == flags
                  and field(reply, "s1") == "abc" and field(reply, "n1") == "-1"
                  and field(reply, "size") == "64" and "buffer=same" in reply,
                  "LCMapStringA(0x%s, 0x%s) reaches Windows 2000 with its flags" % (locale, flags), reply)
    # explicit counts, a size query, NULL arguments: all Windows 2000's to judge
    reply = driver("mapw", INVARIANT, "1000200", wide_hex("abcd"), 0, 2)
    check(field(reply, "n1") == "2" and field(reply, "size") == "0" and field(reply, "flags") == "1000200",
          "LCMapStringW(0x7F) keeps an explicit count and a size query", reply)
    reply = driver("mapw", INVARIANT, "200", "-", 64)
    check(field(reply, "native") == str(N_MAPW) and field(reply, "locale") == ENGLISH,
          "LCMapStringW(0x7F) leaves a NULL source to Windows 2000", reply)
    reply = driver("gstexw", INVARIANT, "1", wide_hex("a\u00e9"))
    check(field(reply, "native") == str(N_GSTEXW) and field(reply, "locale") == ENGLISH and "buffer=same" in reply,
          "GetStringTypeExW(0x7F) classifies as English (Windows 2000 refuses 0x7F)", reply)
    for command, native in (("gstexa", N_GSTEXA), ("gsta", N_GSTA)):
        reply = driver(command, INVARIANT, "1", ansi_hex(b"\xe9a"))
        check(field(reply, "native") == str(native) and field(reply, "locale") == ENGLISH and "buffer=same" in reply,
              "%s(0x7F) classifies with the default table (0x0409)" % command, reply)


def check_formats(driver):
    # Numbers and currency, wide.
    reply = driver("numw", INVARIANT, "0", wide_hex("1234.5"), "-", 64)
    check(observation(reply) == "ret=11 val=num:1234.5" and field(reply, "native") == str(N_NUMW)
          and field(reply, "locale") == ENGLISH and field(reply, "flags") == "0" and field(reply, "fmt") == "2,1,3,.,,,1",
          "GetNumberFormatW(0x7F): the invariant number format, as English", reply)
    for flags in ("80000000", "40000000", "c0000000"):
        reply = driver("numw", INVARIANT, flags, wide_hex("1"), "-", 64)
        check(field(reply, "native") == str(N_NUMW) and field(reply, "flags") == "0",
              "GetNumberFormatW(0x7F, 0x%s) accepted, no flags passed on" % flags, reply)
    for flags, form in (("10", "-"), ("1", "-"), ("80000000", "x"), ("20000000", "-")):
        reply = driver("numw", INVARIANT, flags, wide_hex("1"), form, 64)
        check(field(reply, "err") == str(ERROR_INVALID_FLAGS) and field(reply, "native") == "none",
              "GetNumberFormatW(0x7F, 0x%s, %s) refused like Windows XP" % (flags, form), reply)
    reply = driver("numw", INVARIANT, "0", wide_hex("1"), "x", 64)
    check(field(reply, "fmt") == "1,0,3,,,.,0" and "callerformat" in reply, "GetNumberFormatW(0x7F) explicit format passed", reply)
    reply = driver("curw", INVARIANT, "0", wide_hex("-2"), "-", 64)
    check(field(reply, "native") == str(N_CURW) and field(reply, "locale") == ENGLISH
          and field(reply, "fmt") == "2,1,3,.,,,0,0,\\u00A4", "GetCurrencyFormatW(0x7F): the invariant currency format", reply)
    reply = driver("curw", INVARIANT, "10", wide_hex("-2"), "-", 64)
    check(field(reply, "err") == str(ERROR_INVALID_FLAGS) and field(reply, "native") == "none", "GetCurrencyFormatW bad flag", reply)
    reply = driver("numw", INVARIANT, "0", wide_hex("1234.5"), "-", 0)
    check(observation(reply) == "ret=11", "GetNumberFormatW(0x7F) size query", reply)

    # Dates and times, wide: (flags, format given?, expected native flags, expected own format or error).
    date_cases = [("0", None, "0", "MM/dd/yyyy"), ("1", None, "0", "MM/dd/yyyy"), ("2", None, "0", "dddd, dd MMMM yyyy"),
                  ("8", None, "0", "yyyy MMMM"), ("4", None, "0", "MM/dd/yyyy"), ("80000002", None, "0", "dddd, dd MMMM yyyy"),
                  ("40000001", None, "0", "MM/dd/yyyy"), ("10", None, "10", "MM/dd/yyyy"), ("22", None, "20", "dddd, dd MMMM yyyy"),
                  ("3", None, None, ERROR_INVALID_FLAGS), ("a", None, None, ERROR_INVALID_FLAGS),
                  ("30", None, None, ERROR_INVALID_FLAGS), ("40", None, None, ERROR_INVALID_FLAGS),
                  ("2", "d", None, ERROR_INVALID_FLAGS), ("80000000", "d", None, ERROR_INVALID_FLAGS),
                  ("10", "d", "10", "caller"), ("4", "d", "0", "caller")]
    for flags, given, native_flags, expected in date_cases:
        reply = driver("datew", INVARIANT, flags, wide_hex(given) if given else "-", 64)
        if native_flags is None:
            check(field(reply, "err") == str(expected) and field(reply, "native") == "none",
                  "GetDateFormatW(0x7F, 0x%s, %s) refused like Windows XP" % (flags, given), reply)
        else:
            value = field(reply, "val")
            ok = field(reply, "locale") == ENGLISH and field(reply, "flags") == native_flags and "when=same" in reply
            ok = ok and (("format=caller" in reply and value == "date:" + given) if expected == "caller"
                         else ("format=own" in reply and observation(reply).endswith("val=date:" + expected)))
            check(ok, "GetDateFormatW(0x7F, 0x%s, %s)" % (flags, given), reply)
    reply = driver("datew", INVARIANT, "0", "-", 64, "nowhen")
    check(field(reply, "native") == str(N_DATEW) and "when=same" in reply, "GetDateFormatW(0x7F) passes a NULL date on", reply)
    time_cases = [("0", None, "0", "HH:mm:ss"), ("2", None, "2", "HH:mm:ss"), ("f", None, "f", "HH:mm:ss"),
                  ("80000000", None, "0", "HH:mm:ss"), ("40000001", None, "1", "HH:mm:ss"),
                  ("10", None, None, ERROR_INVALID_FLAGS), ("80000000", "HH", None, ERROR_INVALID_FLAGS),
                  ("2", "hh tt", "2", "caller")]
    for flags, given, native_flags, expected in time_cases:
        reply = driver("timew", INVARIANT, flags, wide_hex(given) if given else "-", 64)
        if native_flags is None:
            check(field(reply, "err") == str(expected) and field(reply, "native") == "none",
                  "GetTimeFormatW(0x7F, 0x%s, %s) refused like Windows XP" % (flags, given), reply)
        else:
            ok = field(reply, "locale") == ENGLISH and field(reply, "flags") == native_flags
            ok = ok and ("format=caller" in reply if expected == "caller" else
                         ("format=own" in reply and observation(reply).endswith("val=time:" + expected)))
            check(ok, "GetTimeFormatW(0x7F, 0x%s, %s)" % (flags, given), reply)

    # The ANSI forms.
    reply = driver("numa", INVARIANT, "0", ansi_hex(b"1234.5"), "-", 64)
    check(observation(reply) == "ret=11 val=num:1234.5" and field(reply, "native") == str(N_NUMW)
          and field(reply, "codepage") == "1252", "GetNumberFormatA(0x7F) formats wide, converts with 1252", reply)
    reply = driver("cura", INVARIANT, "40000000", ansi_hex(b"-1"), "-", 64)
    check(field(reply, "native") == str(N_CURW) and field(reply, "codepage") == "0",
          "GetCurrencyFormatA(0x7F, LOCALE_USE_CP_ACP) converts with CP_ACP", reply)
    reply = driver("numa", INVARIANT, "0", ansi_hex(b"1234.5"), "-", 0)
    check(observation(reply) == "ret=11", "GetNumberFormatA(0x7F) size query in bytes", reply)
    reply = driver("numa", INVARIANT, "0", ansi_hex(b"1234.5"), "-", 5)
    check(field(reply, "err") == "122", "GetNumberFormatA(0x7F) short buffer", reply)
    reply = driver("numa", INVARIANT, "0", ansi_hex(b"1"), "x", 64)
    check(field(reply, "decimal") == ",", "GetNumberFormatA(0x7F) converts the caller's separators", reply)
    reply = driver("numa", INVARIANT, "0", ansi_hex(b"1"), "xnull", 64)
    check(field(reply, "err") == str(ERROR_INVALID_PARAMETER) and field(reply, "native") == "none",
          "GetNumberFormatA(0x7F) NULL separator", reply)
    reply = driver("cura", INVARIANT, "0", ansi_hex(b"1"), "x", 64)
    check(field(reply, "symbol") == "\\u00A4", "GetCurrencyFormatA(0x7F) converts the symbol with 1252", reply)
    reply = driver("cura", INVARIANT, "0", ansi_hex(b"1"), "xnull", 64)
    check(field(reply, "err") == str(ERROR_INVALID_PARAMETER), "GetCurrencyFormatA(0x7F) NULL symbol", reply)
    reply = driver("numa", INVARIANT, "0", "-", "-", 64)
    check(field(reply, "err") == str(ERROR_INVALID_PARAMETER) and field(reply, "native") == "none",
          "GetNumberFormatA(0x7F) NULL value", reply)
    reply = driver("numa", INVARIANT, "10", ansi_hex(b"1"), "-", 64)
    check(field(reply, "err") == str(ERROR_INVALID_FLAGS), "GetNumberFormatA(0x7F) bad flag", reply)
    reply = driver("numa", INVARIANT, "0", ansi_hex(b"1"), "-", -1)
    check(field(reply, "err") == str(ERROR_INVALID_PARAMETER), "GetNumberFormatA(0x7F) negative size", reply)
    driver("long", 700)
    reply = driver("numa", INVARIANT, "0", ansi_hex(b"1"), "-", 1000)
    check(field(reply, "ret") == "701" and field(reply, "val") == "x" * 700, "GetNumberFormatA(0x7F) result longer than the stack buffer", reply)
    reply = driver("numa", INVARIANT, "0", ansi_hex(b"1"), "-", 0)
    check(field(reply, "ret") == "701", "GetNumberFormatA(0x7F) long result size query", reply)
    driver("failalloc")
    reply = driver("numa", INVARIANT, "0", ansi_hex(b"1"), "-", 1000)
    check(field(reply, "err") == "8", "GetNumberFormatA(0x7F) out of memory", reply)
    driver("long", 0)
    reply = driver("datea", INVARIANT, "0", ansi_hex(b"dddd"), 64)
    check(observation(reply) == "ret=10 val=date:dddd" and field(reply, "native") == str(N_DATEW)
          and field(reply, "flags") == "0", "GetDateFormatA(0x7F) converts the format and formats wide", reply)
    before = field(driver("state"), "localtime")
    reply = driver("datea", INVARIANT, "0", "-", 64, "nowhen")
    after = field(driver("state"), "localtime")
    check(int(after) - int(before) == 1 and field(reply, "wyear") == "2011",
          "GetDateFormatA(0x7F, NULL date) takes 'now' once", reply)
    driver("long", 300)
    before = field(driver("state"), "localtime")
    reply = driver("timea", INVARIANT, "0", "-", 1000, "nowhen")
    after = field(driver("state"), "localtime")
    check(field(reply, "ret") == "301" and int(after) - int(before) == 1,
          "GetTimeFormatA(0x7F, NULL time) measures and formats the same moment", reply)
    driver("long", 0)
    reply = driver("timea", INVARIANT, "10", "-", 64)
    check(field(reply, "err") == str(ERROR_INVALID_FLAGS), "GetTimeFormatA(0x7F) bad flag", reply)
    reply = driver("datea", INVARIANT, "40000000", ansi_hex(b"MMMM"), 64)
    check(field(reply, "codepage") == "0", "GetDateFormatA(0x7F, LOCALE_USE_CP_ACP) converts with CP_ACP", reply)
    driver("fail", 1234)
    reply = driver("datea", INVARIANT, "0", ansi_hex(b"MMMM"), 64)
    check(field(reply, "err") == "1234", "GetDateFormatA(0x7F) reports Windows 2000's error", reply)


def check_pass_through(driver):
    """Every other locale reaches the genuine routine untouched, result and error included."""
    commands = [
        (("cmpw", ENGLISH, "1", wide_hex("a"), -1, wide_hex("b"), -1), N_CMPW, "2"),
        (("cmpa", "407", "1", ansi_hex(b"a"), -1, ansi_hex(b"b"), -1), N_CMPA, "3"),
        (("mapw", "41f", "10000", wide_hex("i"), 64), N_MAPW, "7"),
        (("mapa", "41f", "200", ansi_hex(b"i"), 64), N_MAPA, "8"),
        (("glw", "411", "2", 64), N_GLIW, "11"),
        (("gla", "411", "2", 64), N_GLIA, "12"),
        (("valid", "47f", "1"), N_VALID, "13"),
        (("gstexa", "411", "1", ansi_hex(b"a")), N_GSTEXA, "14"),
        (("gsta", "411", "1", ansi_hex(b"a")), N_GSTA, "15"),
        (("gstexw", "411", "1", wide_hex("a")), N_GSTEXW, "16"),
        (("numw", "407", "80000000", wide_hex("1"), "-", 64), N_NUMW, None),
        (("numa", "407", "0", ansi_hex(b"1"), "-", 64), N_NUMA, "21"),
        (("curw", "407", "0", wide_hex("1"), "-", 64), N_CURW, None),
        (("cura", "407", "0", ansi_hex(b"1"), "-", 64), N_CURA, "22"),
        (("datew", "407", "2", "-", 64), N_DATEW, None),
        (("datea", "407", "2", "-", 64), N_DATEA, "23"),
        (("timew", "407", "0", "-", 64), N_TIMEW, None),
        (("timea", "407", "0", "-", 64), N_TIMEA, "24"),
        (("gcw", "407", 1, "2", 64, 0), N_CALW, "31"),
        (("gca", "407", 1, "2", 64, 0), N_CALA, "32"),
        (("enum", "datew", "407", "1"), N_EDATEW, "41"),
        (("enum", "datea", "407", "1"), N_EDATEA, "42"),
        (("enum", "dateexw", "407", "1"), N_EDATEEXW, "43"),
        (("enum", "dateexa", "407", "1"), N_EDATEEXA, "44"),
        (("enum", "timew", "407", "0"), N_ETIMEW, "45"),
        (("enum", "timea", "407", "0"), N_ETIMEA, "46"),
        (("enum", "calw", "407", "2", "1"), N_ECALW, "47"),
        (("enum", "cala", "407", "2", "1"), N_ECALA, "48"),
        (("enum", "calexw", "407", "2", "1"), N_ECALEXW, "49"),
        (("enum", "calexa", "407", "2", "1"), N_ECALEXA, "50"),
    ]
    for command, native, result in commands:
        reply = driver(*command)
        locale = command[2] if command[0] == "enum" else command[1]
        ok = field(reply, "native") == str(native) and field(reply, "locale") == locale
        if result is not None:
            ok = ok and field(reply, "ret") == result
        flags = command[3] if command[0] == "enum" else command[2] if command[0] not in ("gcw", "gca") else command[3]
        ok = ok and int(field(reply, "flags"), 16) == int(flags, 16)
        check(ok, "pass-through %s" % " ".join(str(c) for c in command[:3]), reply)
        driver("fail", 4321)
        reply = driver(*command)
        check(field(reply, "ret") == "0" and field(reply, "err") == "4321",
              "pass-through %s keeps Windows 2000's failure" % command[0], reply)


def check_resolution():
    driver = Driver("names")
    reply = driver("cmpw", ENGLISH, "1", wide_hex("a"), -1, wide_hex("b"), -1)
    check(field(reply, "ret") == "2" and field(reply, "native") == str(N_CMPW),
          "no aliases: kernel32's names are the genuine routines", reply)
    driver.close()

    driver = Driver("forwarding")
    for command in (("cmpw", ENGLISH, "1", wide_hex("a"), -1, wide_hex("b"), -1),
                    ("cmpw", INVARIANT, "1", wide_hex("a"), -1, wide_hex("b"), -1),
                    ("glw", "411", "2", 64), ("datew", INVARIANT, "0", "-", 64), ("enum", "calw", "407", "2", "1")):
        reply = driver(*command)
        check(field(reply, "ret") == "0" and field(reply, "err") == str(ERROR_PROC_NOT_FOUND) and
              field(reply, "native") == "none", "a forwarder back into ExNls is never called: %s" % command[0], reply)
    reply = driver("glw", INVARIANT, "2", 64)
    check(observation(reply) == "ret=39 val=Invariant Language (Invariant Country)",
          "without the genuine routines the invariant locale's own data still answers", reply)
    driver.close()

    driver = Driver("lazy")
    lookups = field(driver("state"), "lookups")
    check(lookups == "0", "lazy: nothing looked up before the first call", lookups)
    reply = driver("cmpw", INVARIANT, "1", wide_hex("a"), -1, wide_hex("b"), -1)
    check(field(reply, "ret") == "2" and field(reply, "locale") == ENGLISH, "lazy: the first call resolves", reply)
    first = int(field(driver("state"), "lookups"))
    driver("cmpw", INVARIANT, "1", wide_hex("a"), -1, wide_hex("b"), -1)
    check(int(field(driver("state"), "lookups")) == first, "lazy: resolution happens once", first)
    driver.close()


# ---------------------------------------------------------------------------
# Windows Vista's locale names, named functions and UI languages
# (exnls_names.c, exnls_namedex.c, exnls_uilang.c) over a fake Windows 2000
# that serves every LCID but the ones marked "unserved".
# ---------------------------------------------------------------------------
def name_arg(text):
    return "-" if text is None else wide_hex(text)


def check_vista_names(driver):
    driver("unserved", "463")              # ps-AF: a Vista locale this Windows 2000 lacks
    driver("defaults", "407", "409", "407", "409")

    def lcid_of(name, flags="0"):
        return driver("ln2l", name_arg(name), flags)
    for name, expected in (("en-US", "ret=409"), ("EN-us", "ret=409"), ("de-DE_phoneb", "ret=10407"),
                           ("es-ES_tradnl", "ret=40a"), ("", "ret=7f"), ("!x-sys-default-locale", "ret=409"),
                           ("xx-YY", "ret=0 err=87"), ("ps-AF", "ret=0 err=87"), ("en US", "ret=0 err=87"),
                           ("en", "ret=0 err=87"), (None, "ret=0 err=87")):
        check(lcid_of(name) == expected, "LocaleNameToLCID(%r)" % name, lcid_of(name))
    check(lcid_of("en-US", "1") == "ret=0 err=87", "LocaleNameToLCID refuses a flag")

    for lcid, expected in (("409", "ret=6 val=en-US"), ("10407", "ret=13 val=de-DE_phoneb"), ("7f", "ret=1 val="),
                           ("400", "ret=6 val=de-DE"), ("800", "ret=6 val=en-US"), ("9", "ret=6 val=en-US"),
                           ("463", "ret=0 err=87"), ("1234", "ret=0 err=87")):
        reply = driver("l2ln", lcid, 85, 0)
        check(observation(reply) == expected, "LCIDToLocaleName(0x%s)" % lcid, reply)
    check(observation(driver("l2ln", "409", 0, 0, "null")) == "ret=6", "LCIDToLocaleName size query")
    check(observation(driver("l2ln", "409", 5, 0)) == "ret=0 err=122", "LCIDToLocaleName short buffer")
    check(observation(driver("l2ln", "409", 85, 1)) == "ret=0 err=87", "LCIDToLocaleName refuses a flag")

    for name, expected in (("en-US", "1"), ("", "1"), ("!x-sys-default-locale", "0"), (None, "0"), ("xx-YY", "0"),
                           ("ps-AF", "0"), ("en_US", "0")):
        check(driver("ivln", name_arg(name)) == "ret=" + expected, "IsValidLocaleName(%r)" % name)

    check(observation(driver("udln", 85)) == "ret=6 val=de-DE", "GetUserDefaultLocaleName")
    check(observation(driver("udln", 3)) == "ret=0 err=266", "GetUserDefaultLocaleName short: ERROR_CANNOT_COPY")
    driver("impersonate", 1)
    check(observation(driver("udln", 3)) == "ret=0 err=122", "GetUserDefaultLocaleName short, impersonating")
    driver("impersonate", 0)
    check(observation(driver("udln", -1)) == "ret=0 err=87", "GetUserDefaultLocaleName negative size")
    check(observation(driver("sdln", 85)) == "ret=6 val=en-US", "GetSystemDefaultLocaleName")
    check(observation(driver("sdln", 0)) == "ret=0 err=122", "GetSystemDefaultLocaleName size 0 is no query")

    for name, expected in (("en", "en-US"), ("en-XX", "en-US"), ("en-Latn-RU", "en-US"), ("EN-ru-foo", "en-US"),
                           ("es", "es-ES"), ("es-ES_tradnl", "es-ES_tradnl"), ("zh-Hant", "zh-TW"),
                           ("zh-Hans", "zh-CN"), ("sr", "sr-Latn-CS"), ("ga", "ga-IE"), ("tzm", "tzm-Latn-DZ"),
                           ("ps", ""), ("zz", ""), ("", ""), (None, "de-DE")):
        reply = driver("rln", name_arg(name), 85)
        check(observation(reply) == "ret=%d val=%s" % (len(expected) + 1, expected), "ResolveLocaleName(%r)" % name, reply)
    check(observation(driver("rln", name_arg("en"), 0)) == "ret=6", "ResolveLocaleName size query")
    check(observation(driver("rln", name_arg("en"), 3)) == "ret=0 err=122", "ResolveLocaleName short buffer")
    check(observation(driver("rln", name_arg("en US"), 85)) == "ret=0 err=87", "ResolveLocaleName bad name")

    # Vista's types: by name, for a locale's record; LOCALE_IGEOID; the gap.
    for name, ltype, expected in (("fr-FR", "69", "ret=14 val=Non Num\\u00E9rique"), ("fr-FR", "60", "ret=3 val=lu"),
                                  ("ja-JP", "6c", "ret=16 val=Hani;Hira;Kana;"), ("en-US", "5b", "ret=4 val=244"),
                                  ("en-US", "2000005b", "ret=2 num=244"), ("en-US", "2000005c", "ret=0 err=1004"),
                                  ("en-US", "5f", "ret=0 err=1004"), ("de-DE", "6d", "ret=3 val=de"),
                                  ("de-DE", "6f", "ret=7 val=Native"), ("ar-SA", "6e", "ret=3 val=en"),
                                  ("ps-AF", "5c", "ret=0 err=87"), (None, "5c", "ret=6 val=de-DE")):
        reply = driver("glex", name_arg(name), ltype, 100)
        check(observation(reply) == expected.replace("\\\\", "\\"), "GetLocaleInfoEx(%r, 0x%s)" % (name, ltype), reply)
    driver("defaults", "407", "409", "409", "409")
    check(observation(driver("glex", name_arg("de-DE"), "6f", 100)) == "ret=5 val=Lang",
          "LOCALE_SLANGDISPLAYNAME: the English name under an English user interface")
    driver("defaults", "407", "409", "407", "409")

    # EnumSystemLocalesEx over a fake Nls registry: group 1 installed, group 7 not.
    driver("regclear")
    for key, name, data in (("locale", "00000409", "1"), ("locale", "00000407", "1"), ("locale", "0000040a", "1"),
                            ("locale", "00000463", "1"), ("locale", "00000411", "7"),
                            ("alternate", "00010407", "1"), ("alternate", "0000040a", "1"),
                            ("alternate", "00040411", "7"), ("groups", "1", "1"), ("groups", "7", "=")):
        driver("regset", key, name, 1, data)
    reply = driver("enumex", "0")
    check(observation(reply) == "ret=1 values=en-US@1|de-DE@1|de-DE_phoneb@4|es-ES_tradnl@4",
          "EnumSystemLocalesEx(LOCALE_ALL): installed locales, then alternate sorts", reply)
    reply = driver("enumex", "4")
    check(observation(reply) == "ret=1 values=de-DE_phoneb@4|es-ES_tradnl@4|ja-JP_radstr@4",
          "EnumSystemLocalesEx(LOCALE_ALTERNATE_SORTS): every alternate sort", reply)
    driver("stopfirst", 1)
    check(observation(driver("enumex", "1")) == "ret=1 values=en-US@1", "EnumSystemLocalesEx stops when the callback says so")
    driver("stopfirst", 0)
    check(observation(driver("enumex", "8")) == "ret=0 err=1004 values=", "EnumSystemLocalesEx refuses Windows 7's flags")
    driver("regclear")

    # UI languages: user 0x0407 (German MUI), system 0x0409.
    for which, flags, expected in (("user", "0", "ret=1 count=1 size=7 list=de-DE"),
                                   ("user", "4", "ret=1 count=1 size=6 list=0407"),
                                   ("system", "8", "ret=1 count=1 size=7 list=en-US"),
                                   ("system", "400", "ret=1 count=1 size=7 list=en-US"),
                                   ("thread", "0", "ret=1 count=3 size=16 list=de-DE,en-US,en"),
                                   ("thread", "10", "ret=1 count=4 size=19 list=de-DE,de,en-US,en"),
                                   ("thread", "40", "ret=1 count=0 size=2 list="),
                                   ("thread", "14", "ret=1 count=4 size=21 list=0407,0007,0409,0009"),
                                   ("user", "c", "ret=0 err=87 count=61166 size=100"),
                                   ("thread", "50", "ret=0 err=87 count=61166 size=100"),
                                   ("user", "1", "ret=0 err=87 count=61166 size=100")):
        reply = driver("uil", which, flags, 100)
        check(reply == expected, "Get%sPreferredUILanguages(0x%s)" % (which.capitalize(), flags), reply)
    check(driver("uil", "user", "0", 0) == "ret=1 count=1 size=7", "user list size query")
    check(driver("uil", "system", "0", 3) == "ret=0 err=122 count=1 size=7", "system list short buffer")
    check(driver("stl", "8", "fr-FR,xx-YY,ja-JP,fr-FR") == "ret=1 count=2", "SetThreadPreferredUILanguages")
    check(driver("uil", "thread", "40", 100) == "ret=1 count=2 size=13 list=fr-FR,ja-JP", "the thread's own list")
    check(driver("uil", "thread", "0", 100) == "ret=1 count=5 size=28 list=fr-FR,ja-JP,de-DE,en-US,en",
          "the thread's merged list")
    check(driver("stl", "4", "040c,0400") == "ret=0 err=50", "a default-locale ID is not supported")
    check(driver("stl", "8", "xx-YY") == "ret=0 err=31", "no language at all: ERROR_GEN_FAILURE")
    check(driver("stl", "100", "-") == "ret=1 count=61166", "MUI_CONSOLE_FILTER")
    driver("defaults", "407", "409", "401", "409")
    check(driver("uil", "thread", "0", 100) == "ret=1 count=4 size=22 list=fr-FR,ja-JP,en,en-US",
          "the console filter shows Arabic's console language", driver("uil", "thread", "0", 100))
    driver("defaults", "407", "409", "407", "409")
    check(driver("stl", "1", "-") == "ret=1 count=61166", "MUI_RESET_FILTERS")
    check(driver("stl", "8", "-") == "ret=1 count=61166", "a NULL list clears the thread's languages")
    check(driver("uil", "thread", "40", 100) == "ret=1 count=0 size=2 list=", "cleared")
    check(driver("stl", "8", "en-US") == "ret=1 count=1", "set again")
    driver("threadexit")
    check(driver("uil", "thread", "40", 100) == "ret=1 count=0 size=2 list=", "a thread's list ends with the thread")
    driver("defaults", "409", "409", "409", "409")


def main():
    build()
    xp = load_reference()
    check(len(xp) > 1900, "Windows XP reference loaded", len(xp))
    driver = Driver("aliases")
    check(int(field(driver("state"), "lookups")) == 30 + 5, "DllMain looks up the 30 routines and 5 ntdll routines once")
    reference = vista_reference(xp)
    check_locale_info(driver, reference)
    check_calendar_info(driver, reference)
    check_validity(driver, xp)
    check_enumerations(driver, xp)
    check_sorting(driver)
    check_formats(driver)
    check_pass_through(driver)
    check_vista_names(driver)
    state = driver("state")
    check(field(state, "allocations") == "0" and field(state, "openkeys") == "0", "nothing leaked", state)
    driver.close()
    check_resolution()
    return report()


if __name__ == "__main__":
    sys.exit(main())
