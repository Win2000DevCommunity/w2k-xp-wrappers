#!/usr/bin/env python3
"""
exlayers_hosttest.py -- verify include/exlayers.h on the build host: Windows
XP's version layers and its reading of the __COMPAT_LAYER environment
variable, which ExCompat (applying a layer, passing it down a process tree)
and ExSpoof (naming the layer of the version it gives a program) share.

The expected answers are Windows XP SP3's, as reverse-engineered from its
apphelp.dll (SdbGetMatchingExe, SdbParseLayerString), shimeng.dll
(SeiCheckLayerEnvVarFlags, SeiSetLayerEnvVar, SeiBuildShimRefArray,
SeiLayersCheck) and kernel32.dll (BaseCheckAppcompatCache):

  * a layer string's flags ('!' and '#', read from its first character on)
    and its layer names (white space and flag characters skipped, then
    white-space separated names matched whole and without regard to case, at
    most 260 characters read), the first version layer winning;
  * the layer ExSpoof names for each exact version -- and that every preset
    of include/exverpresets.h (what ExSpoofGui and ExCompatCfg offer) has
    one, which reads back as the same version;
  * the inherited value a process keeps (starting with '!' or '!' second);
  * the value a layered process writes for its children;
  * which programs get no inherited layer (the system directory at any
    depth, the Windows directory directly), on Windows directories of any
    name and drive, and the system directory's cmd.exe, which keeps the
    variable;
  * ExWrapper's own rule for the system directory's msiexec.exe, which gets,
    sees and passes on a layer like a setup program;
  * finding the variable in a Unicode or ANSI environment block -- never
    reading past the block (AddressSanitizer) -- including double-byte code
    page text in other entries.

Usage:  python3 test/host/exlayers_hosttest.py      (exit status 0 = all pass)
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import HERE, INCLUDE_DIR, LineDriver, build_driver, check, report, temporary_path  # noqa: E402

DRIVER = temporary_path("exlayers_hostdriver")


def wide(text):
    """A string as the driver's UTF-16LE hex token ("-" for None)."""
    return "-" if text is None else text.encode("utf-16-le").hex()


def unwide(token):
    return "" if token == "-" else bytes.fromhex(token).decode("utf-16-le")


def main():
    build_driver(DRIVER, [os.path.join(HERE, "exlayers_hostdriver.c")], windows_sources=False)
    driver = LineDriver(DRIVER)

    def read(text):
        return driver.call("read", wide(text))

    # ---- reading a layer string (flags + first version layer) -------------
    cases = [
        ("WINXPSP3",              "flags=-- layer=WINXPSP3"),
        ("winxpsp3",              "flags=-- layer=WINXPSP3"),      # names without regard to case
        ("WinXpSp2",              "flags=-- layer=WINXPSP2"),
        ("  WINXPSP3 256COLOR",   "flags=-- layer=WINXPSP3"),      # other layers ignored
        ("256COLOR WINXPSP2",     "flags=-- layer=WINXPSP2"),      # first VERSION layer
        ("WIN2000 WINXPSP3",      "flags=-- layer=WIN2000"),       # the first one wins
        ("WINXPSP3\tWIN2000",     "flags=-- layer=WINXPSP3"),      # tab separates too
        ("!WIN2000",              "flags=!- layer=WIN2000"),
        ("#WINXPSP3",             "flags=-# layer=WINXPSP3"),
        ("!#WINXPSP3",            "flags=!# layer=WINXPSP3"),
        ("#!WINXPSP3 ",           "flags=!# layer=WINXPSP3"),
        (" #WINXPSP3",            "flags=-- layer=WINXPSP3"),      # flags only from the first char
        ("# ! WINXPSP3",          "flags=-# layer=WINXPSP3"),      # parser skips flags and blanks
        ("WINXPSP3X",             "flags=-- layer=-"),             # whole names only
        ("WINXPSP",               "flags=-- layer=-"),
        ("XWINXPSP3",             "flags=-- layer=-"),
        ("WINXP",                 "flags=-- layer=WINXP"),
        ("WINSRV03SP1",           "flags=-- layer=WINSRV03SP1"),   # not WINSRV03
        ("WINSRV03",              "flags=-- layer=WINSRV03"),
        ("WINSRV2003",            "flags=-- layer=WINSRV2003"),
        ("VISTA",                 "flags=-- layer=VISTA"),
        ("VISTASP1",              "flags=-- layer=VISTASP1"),
        ("VISTASP2 RUNASADMIN",   "flags=-- layer=VISTASP2"),
        ("NT4SP5",                "flags=-- layer=NT4SP5"),
        ("~ WINXPSP3",            "flags=-- layer=WINXPSP3"),      # Windows 7's '~' is just a token
        (None,                    "flags=-- layer=-"),
        ("   ",                   "flags=-- layer=-"),
        ("!#",                    "flags=!# layer=-"),
        # ExWrapper's own name, "every program the Windows it needs".
        ("WINXPSP3 NEWERNT",      "flags=-- layer=WINXPSP3 newer"),
        ("newernt  VISTASP2 ",    "flags=-- layer=VISTASP2 newer"),
        ("#WINXPSP3 256COLOR NEWERNT WIN2000", "flags=-# layer=WINXPSP3 newer"),
        ("NEWERNT",               "flags=-- layer=- newer"),
        ("WINXPSP3 NEWERNTX XNEWERNT NEWER", "flags=-- layer=WINXPSP3"),
        ("WIN10",                 "flags=-- layer=WIN10"),
        ("WIN81RTM",              "flags=-- layer=WIN81RTM"),
        ("WIN8RTM",               "flags=-- layer=WIN8RTM"),
        ("WIN7RTM DISABLEDWM",    "flags=-- layer=WIN7RTM"),       # as Windows 8 writes it
        ("WINSRV03SP2",           "flags=-- layer=WINSRV03SP2"),
    ]
    for text, expected in cases:
        answer = read(text)
        check(answer == expected, "read %r" % text, "got %r expected %r" % (answer, expected))

    # At most 260 characters are read (apphelp reads 260 + NUL).
    padding = "X" * 249 + " "                                     # 250 characters
    check(read(padding + "WINXPSP3") == "flags=-- layer=WINXPSP3", "read: a name ending at 258 is read")
    padding = "X" * 255 + " "                                     # 256 characters
    check(read(padding + "WINXPSP3") == "flags=-- layer=-", "read: a name past 260 characters is not")

    # ---- the layer ExSpoof names for a version ------------------------------
    versions = [
        ((5, 1, 2600, 3), "WINXPSP3"), ((5, 1, 2600, 2), "WINXPSP2"), ((5, 1, 2600, 1), "WINXPSP1"),
        ((5, 1, 2600, 0), "WINXP"), ((5, 2, 3790, 0), "WINSRV03"), ((5, 2, 3790, 1), "WINSRV03SP1"),
        ((5, 2, 3790, 2), "WINSRV03SP2"),
        ((6, 0, 6000, 0), "VISTARTM"), ((6, 0, 6001, 1), "VISTASP1"), ((6, 0, 6002, 2), "VISTASP2"),
        ((6, 1, 7600, 0), "WIN7RTM"), ((6, 1, 7601, 1), "WIN7SP1"), ((6, 2, 9200, 0), "WIN8RTM"),
        ((6, 3, 9600, 0), "WIN81RTM"), ((10, 0, 19045, 0), "WIN10"),
        ((5, 0, 2195, 4), "WIN2000"), ((4, 0, 1381, 5), "NT4SP5"),
        ((6, 4, 9841, 0), "-"), ((5, 1, 2600, 4), "-"), ((5, 1, 2601, 3), "-"), ((0, 0, 0, 0), "-"),
    ]
    for (major, minor, build, sp), expected in versions:
        answer = driver.call("version", str(major), str(minor), str(build), str(sp))
        check(answer == expected, "version %d.%d.%d sp%d" % (major, minor, build, sp),
              "got %r expected %r" % (answer, expected))

    # Every preset ExSpoofGui / ExCompatCfg offer has a layer naming exactly
    # its version (so a one-time spoof reaches the programs it starts).
    presets_source = open(os.path.join(INCLUDE_DIR, "exverpresets.h"), encoding="utf-8").read()
    presets = re.findall(r'\{\s*"(\w+)",\s*"[^"]*",\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+)\s*\}', presets_source)
    check(len(presets) >= 5, "exverpresets.h presets found", str(len(presets)))
    for token, major, minor, build, sp in presets:
        name = driver.call("version", major, minor, build, sp)
        check(name != "-", "preset %s has a layer" % token, "%s.%s.%s sp%s" % (major, minor, build, sp))
        if name != "-":
            check(read(name) == "flags=-- layer=" + name, "preset %s's layer %s reads back" % (token, name))

    # ---- "every program the Windows it needs": an inherited layer, and the
    #      Windows a program's file header names ----------------------------------
    for inherited, header, expected in [
            ("WINXPSP3", (4, 0), "WINXPSP3"), ("WINXPSP3", (5, 0), "WINXPSP3"), ("WINXPSP3", (5, 1), "WINXPSP3"),
            ("WINXPSP2", (5, 1), "WINXPSP2"),                      # the same Windows: nothing newer about it
            ("WINXPSP3", (5, 2), "WINSRV03SP2"), ("WINXPSP3", (6, 0), "VISTASP2"), ("WINXPSP3", (6, 1), "WIN7SP1"),
            ("WINXPSP3", (6, 2), "WIN8RTM"), ("WINXPSP3", (6, 3), "WIN81RTM"), ("WINXPSP3", (10, 0), "WIN10"),
            ("WINXPSP3", (6, 4), "WIN10"), ("WINXPSP3", (11, 0), "WIN10"), ("WINXPSP3", (99, 99), "WIN10"),
            ("VISTASP2", (5, 1), "VISTASP2"), ("VISTASP2", (6, 0), "VISTASP2"), ("VISTASP2", (6, 1), "WIN7SP1"),
            ("WIN10", (6, 0), "WIN10"), ("WIN10", (12, 0), "WIN10"), ("WIN2000", (5, 1), "WINXPSP3"),
            ("NT4SP5", (5, 0), "WIN2000"), ("-", (6, 0), "-")]:
        answer = driver.call("program", inherited, str(header[0]), str(header[1]))
        check(answer == expected, "program made for %d.%d inherits %s" % (header + (inherited,)),
              "got %r expected %r" % (answer, expected))

    # ---- which inherited values a process keeps as they are -----------------
    for text, expected in [(None, "0"), ("WINXPSP3", "0"), ("!WINXPSP3", "1"), ("#!WINXPSP3", "1"),
                           ("##!WINXPSP3", "0"), ("!", "1"), ("#", "0"), (" !WINXPSP3", "1")]:
        answer = driver.call("kept", wide(text))
        check(answer == expected, "kept %r" % text, "got %r expected %r" % (answer, expected))

    # ---- the value a layered process writes for its children ----------------
    for bang, hash_flag, layer, newer, expected in [
            (0, 0, "WINXPSP3", 0, "WINXPSP3 "), (1, 0, "WIN2000", 0, "!WIN2000 "), (0, 1, "WINXPSP3", 0, "#WINXPSP3 "),
            (1, 1, "VISTASP2", 0, "!#VISTASP2 "), (0, 0, "-", 0, ""),
            (0, 0, "WINXPSP3", 1, "WINXPSP3 NEWERNT "), (0, 1, "WIN7SP1", 1, "#WIN7SP1 NEWERNT "), (0, 0, "-", 1, "")]:
        answer = unwide(driver.call("propagate", str(bang), str(hash_flag), layer, str(newer)))
        check(answer == expected, "propagate %d %d %s %d" % (bang, hash_flag, layer, newer),
              "got %r expected %r" % (answer, expected))
        if newer and layer != "-":                                 # and a child reads the same out of it
            check(read(answer) == "flags=-%s layer=%s newer" % ("#" if hash_flag else "-", layer),
                  "propagate: %r reads back" % answer)

    # ---- a path in a directory (any depth, or directly) ------------------------
    def in_directory(path, directory, directly):
        return driver.call("indir", wide(path), wide(directory), "1" if directly else "0")

    layouts = [("C:\\WINNT\\system32", "C:\\WINNT"),                 # English default
               ("C:\\WINNT\\system32\\", "C:\\WINNT\\"),             # with trailing backslashes
               ("D:\\WINDOWS\\System32", "D:\\WINDOWS")]             # another drive and name
    for system_dir, windows_dir in layouts:
        root = windows_dir.rstrip("\\")
        sysd = system_dir.rstrip("\\")
        for path, in_system, directly_in_windows in [
                (sysd + "\\cmd.exe", "1", "0"),
                (sysd.lower() + "\\WBEM\\wmiprvse.exe", "1", "0"),     # any depth, any case
                (root + "\\notepad.exe", "0", "1"),                    # directly in it
                (root.upper() + "\\EXPLORER.EXE", "0", "1"),
                (root + "\\Temp\\setup.exe", "0", "0"),                # a folder below it
                (root + "\\テスト\\setup.exe", "0", "0"),               # non-ASCII folder
                (root + "X\\notepad.exe", "0", "0"),                   # a longer name
                (sysd + "x\\a.exe", "0", "0"),
                ("E:\\Adobe CS4\\Setup.exe", "0", "0"),
                (root, "0", "0"), (root + "\\", "0", "0"),              # the folder itself
                (root[:3], "0", "0")]:                                 # shorter than the folder
            answer = in_directory(path, system_dir, False)
            check(answer == in_system, "in system dir %r (%s)" % (path, system_dir),
                  "got %r expected %r" % (answer, in_system))
            answer = in_directory(path, windows_dir, True)
            check(answer == directly_in_windows, "directly in Windows dir %r (%s)" % (path, windows_dir),
                  "got %r expected %r" % (answer, directly_in_windows))
    check(in_directory("C:\\WINNT\\notepad.exe", None, True) == "0", "indir: unknown directory")

    # ---- Windows XP's decision for one process (measured on XP SP3, see
    #      test/layerinheritancetest.c; the saved-layer and '!' cases by RE) ----
    def decide(path, inherited, saved=None, system_dir="C:\\WINNT\\system32", windows_dir="C:\\WINNT"):
        return driver.call("decide", wide(path), wide(system_dir), wide(windows_dir),
                           wide(inherited), wide(saved))

    program = "E:\\Adobe CS4\\Setup.exe"
    system_program = "C:\\WINNT\\system32\\LAYERSYS.EXE"
    windows_program = "C:\\WINNT\\LAYERWIN.EXE"
    decisions = [
        (program, "WIN2000", None,                     "apply=1 write=1 remove=0 layer=WIN2000"),
        (program, "WINXPSP3", None,                    "apply=1 write=1 remove=0 layer=WINXPSP3"),
        (program, "!WINXPSP3", None,                   "apply=1 write=0 remove=0 layer=WINXPSP3"),  # kept
        (program, None, "WINXPSP3",                    "apply=1 write=1 remove=0 layer=WINXPSP3"),  # saved layer
        (program, "WIN2000", "WINXPSP3",               "apply=1 write=1 remove=0 layer=WINXPSP3"),  # saved wins
        (program, "256COLOR", None,                    "apply=0 write=0 remove=0 layer=-"),         # no version layer
        (program, None, None,                          "apply=0 write=0 remove=0 layer=-"),
        (system_program, "WIN2000", None,              "apply=0 write=0 remove=1 layer=-"),         # dropped
        (system_program, "256COLOR", None,             "apply=0 write=0 remove=1 layer=-"),         # whatever it holds
        (system_program, "WIN2000", "WINXPSP3",        "apply=0 write=0 remove=1 layer=-"),         # saved one too
        ("C:\\WINNT\\system32\\cmd.exe", "WIN2000", None, "apply=0 write=0 remove=0 layer=-"),  # cmd keeps it
        (system_program, "#WIN2000", None,             "apply=0 write=1 remove=0 layer=WIN2000"),   # '#': passed on only
        (system_program, None, "WINXPSP3",             "apply=0 write=1 remove=0 layer=WINXPSP3"),  # saved: passed on only
        (windows_program, "WIN2000", None,             "apply=0 write=0 remove=1 layer=-"),
        (windows_program, "#WIN2000", None,            "apply=1 write=1 remove=0 layer=WIN2000"),   # '#': applies
        ("C:\\WINNT\\LAYERDIR\\LAYERSUB.EXE", "WIN2000", None, "apply=1 write=1 remove=0 layer=WIN2000"),
        (program, "WINXPSP3 NEWERNT ", None,           "apply=1 write=1 remove=0 layer=WINXPSP3 newer"),
        (program, "WINXPSP3 NEWERNT ", "WIN2000",      "apply=1 write=1 remove=0 layer=WIN2000"),   # its own choice
        (program, "NEWERNT", None,                     "apply=0 write=0 remove=0 layer=-"),         # nothing to begin with
        (system_program, "WINXPSP3 NEWERNT ", None,    "apply=0 write=0 remove=1 layer=-"),
        ("C:\\WINNT\\system32\\cmd.exe", "WINXPSP3 NEWERNT ", None, "apply=0 write=0 remove=0 layer=-"),
    ]
    # Windows Installer's program is part of the setup that started it: like
    # `program`, with an inherited layer and with a saved one.
    windows_installer = "C:\\WINNT\\system32\\msiexec.exe"
    decisions += [(windows_installer, inherited, saved, expected)
                  for path, inherited, saved, expected in decisions if path == program]
    for path, inherited, saved, expected in decisions:
        answer = decide(path, inherited, saved)
        check(answer == expected, "decide %r inherited=%r saved=%r" % (path, inherited, saved),
              "got %r expected %r" % (answer, expected))
    check(decide("D:\\Windows\\System32\\x.exe", "WIN2000", None, "D:\\WINDOWS\\system32", "D:\\WINDOWS")
          == "apply=0 write=0 remove=1 layer=-", "decide: another Windows folder name and drive")

    def command_processor(path, system_dir):
        return driver.call("cmd", wide(path), wide(system_dir))

    for path, expected in [("C:\\WINNT\\system32\\cmd.exe", "1"), ("c:\\winnt\\SYSTEM32\\CMD.EXE", "1"),
                           ("C:\\WINNT\\system32\\cmd.exe.bak", "0"), ("C:\\WINNT\\system32\\wbem\\cmd.exe", "0"),
                           ("C:\\WINNT\\cmd.exe", "0"), ("D:\\tools\\cmd.exe", "0"),
                           ("C:\\WINNT\\system32\\cmdx.exe", "0")]:
        for system_dir in ("C:\\WINNT\\system32", "C:\\WINNT\\system32\\"):
            answer = command_processor(path, system_dir)
            check(answer == expected, "cmd %r (%s)" % (path, system_dir), "got %r expected %r" % (answer, expected))

    for path, expected in [("C:\\WINNT\\system32\\msiexec.exe", "1"), ("c:\\winnt\\SYSTEM32\\MsiExec.EXE", "1"),
                           ("C:\\WINNT\\system32\\msiexec.exe.bak", "0"), ("C:\\WINNT\\msiexec.exe", "0"),
                           ("C:\\WINNT\\system32\\dllcache\\msiexec.exe", "0"), ("E:\\setup\\msiexec.exe", "0"),
                           ("C:\\WINNT\\system32\\msiexe", "0"), ("C:\\WINNT\\system32\\", "0"), ("C:\\WINNT", "0")]:
        for system_dir in ("C:\\WINNT\\system32", "C:\\WINNT\\system32\\"):
            answer = driver.call("installer", wide(path), wide(system_dir))
            check(answer == expected, "installer %r (%s)" % (path, system_dir), "got %r expected %r" % (answer, expected))
    check(driver.call("installer", wide(windows_installer), "-") == "0", "installer: unknown system directory")
    check(decide("D:\\Fenster\\System32\\MSIEXEC.EXE", "WINXPSP3", None, "D:\\Fenster\\system32", "D:\\Fenster")
          == "apply=1 write=1 remove=0 layer=WINXPSP3", "decide: msiexec.exe in another Windows folder")

    # ---- the variable in an environment block --------------------------------
    def find_env(entries, unicode=True, limit=None, capacity=261, terminate=True):
        if unicode:
            data = b"".join(e.encode("utf-16-le") + b"\0\0" for e in entries) + (b"\0\0" if terminate else b"")
            characters = len(data) // 2
        else:
            data = b"".join((e if isinstance(e, bytes) else e.encode("latin-1")) + b"\0" for e in entries)
            data += (b"\0" if terminate else b"")
            characters = len(data)
        if limit is None:
            limit = characters
        reply = driver.call("findenv", "1" if unicode else "0", data.hex() if data else "-",
                            str(limit), str(capacity))
        found, value = reply.split(" ")
        return found == "found=1", unwide(value.split("=", 1)[1])

    for unicode in (True, False):
        kind = "unicode" if unicode else "ansi"
        check(find_env(["A=1", "__COMPAT_LAYER=WINXPSP3", "B=2"], unicode) == (True, "WINXPSP3"), kind + ": found")
        check(find_env(["__compat_layer=WIN2000"], unicode) == (True, "WIN2000"), kind + ": name without case")
        check(find_env(["=C:=C:\\", "__COMPAT_LAYER=!WINXPSP2 "], unicode) == (True, "!WINXPSP2 "),
              kind + ": after a drive's current-directory entry")
        check(find_env(["X__COMPAT_LAYER=1", "B=2"], unicode) == (False, ""), kind + ": only at an entry's start")
        check(find_env(["__COMPAT_LAYERS=1"], unicode) == (False, ""), kind + ": longer name")
        check(find_env(["__COMPAT_LAYER"], unicode) == (False, ""), kind + ": no '='")
        check(find_env(["__COMPAT_LAYER="], unicode) == (True, ""), kind + ": empty value")
        check(find_env([], unicode) == (False, ""), kind + ": empty block")
        check(find_env(["A=1", "__COMPAT_LAYER=WINXPSP3"], unicode, capacity=5) == (True, "WINX"),
              kind + ": value cut to the capacity")
        # An unterminated block, examined only up to its end (ASan watches).
        check(find_env(["A=1", "B=2"], unicode, terminate=False) == (False, ""), kind + ": unterminated, absent")
        check(find_env(["A=1", "__COMPAT_LAYER=WINXPSP3"], unicode, terminate=False) == (True, "WINXPSP3"),
              kind + ": unterminated, present")
        check(find_env(["__COMPAT_LAY"], unicode, terminate=False)[0] is False, kind + ": cut inside the name")
    # Double-byte (Shift-JIS) text in other entries, ASCII bytes inside it.
    shift_jis_entry = "USERPROFILE=C:\\Documents and Settings\\テスト".encode("shift_jis")
    check(find_env([shift_jis_entry, b"__COMPAT_LAYER=WINXPSP3"], unicode=False) == (True, "WINXPSP3"),
          "ansi: after double-byte text")
    check(find_env(["PATH=C:\\テスト", "__COMPAT_LAYER=WINXPSP3"]) == (True, "WINXPSP3"), "unicode: after non-ASCII")

    # ---- removing the variable from a Unicode block (a system program child) --
    def remove_env(entries, limit=None, slack=0, terminate=True):
        data = b"".join(e.encode("utf-16-le") + b"\0\0" for e in entries) + (b"\0\0" if terminate else b"")
        data += b"\xAA\xAA" * slack                     # bytes after the block stay untouched
        if limit is None:
            limit = len(data) // 2
        removed, block = driver.call("removeenv", data.hex() if data else "-", str(limit)).split(" ")
        return removed == "removed=1", bytes.fromhex(block.split("=", 1)[1]) if block != "block=-" else b""

    def unicode_block(entries, pad_characters=0, slack=0):
        data = b"".join(e.encode("utf-16-le") + b"\0\0" for e in entries) + b"\0\0"
        return data + b"\0\0" * pad_characters + b"\xAA\xAA" * slack

    removed, after = remove_env(["A=1", "__COMPAT_LAYER=WINXPSP3 ", "B=2"], slack=3)
    check(removed and after == unicode_block(["A=1", "B=2"], pad_characters=len("__COMPAT_LAYER=WINXPSP3 ") + 1,
                                             slack=3),
          "removeenv: middle entry removed, tail cleared, bytes after the block untouched", after.hex())
    removed, after = remove_env(["__compat_layer=WIN2000", "=C:=C:\\"])
    check(removed and after.startswith(unicode_block(["=C:=C:\\"])), "removeenv: first entry, any case")
    removed, after = remove_env(["A=1", "__COMPAT_LAYER="])
    check(removed and after.startswith(unicode_block(["A=1"])), "removeenv: last entry, empty value")
    removed, after = remove_env(["A=1", "X__COMPAT_LAYER=1", "__COMPAT_LAYERS=2"])
    check(not removed and after == unicode_block(["A=1", "X__COMPAT_LAYER=1", "__COMPAT_LAYERS=2"]),
          "removeenv: look-alike names left alone")
    removed, after = remove_env(["A=1", "__COMPAT_LAYER=WINXPSP3"], terminate=False)
    check(not removed, "removeenv: no block end within the limit -> unchanged")
    removed, after = remove_env([], terminate=True)
    check(not removed, "removeenv: empty block")

    # ---- a copy of a Unicode block with the variable set ---------------------
    def set_env(entries, value, capacity=None, limit=None, terminate=True):
        """(the characters it needs, the copy's bytes); as much room as it needs when no capacity is given."""
        data = b"".join(e.encode("utf-16-le") + b"\0\0" for e in entries) + (b"\0\0" if terminate else b"")
        if limit is None:
            limit = len(data) // 2
        call = lambda room: driver.call("setenv", data.hex() if data else "-", str(limit), wide(value), str(room))  # noqa: E731
        if capacity is None:
            capacity = int(call(0).split(" ")[0].split("=")[1])
        needed, copy = call(capacity).split(" ")
        copy = copy.split("=", 1)[1]
        return int(needed.split("=")[1]), b"" if copy == "-" else bytes.fromhex(copy)

    layer = "__COMPAT_LAYER=WINXPSP3"
    set_cases = [
        (["ALLUSERSPROFILE=C:\\D", "windir=C:\\WINNT"], ["ALLUSERSPROFILE=C:\\D", "windir=C:\\WINNT", layer],
         "behind the letters, which the underscore follows"),
        (["=C:=C:\\", "=ExitCode=00000001", "A=1"], ["=C:=C:\\", "=ExitCode=00000001", "A=1", layer],
         "the entries that start with '=' stay in front"),
        (["A=1", "__A=1", "__D=2", "~X=3"], ["A=1", "__A=1", layer, "__D=2", "~X=3"], "in its place in the alphabet"),
        (["A=1", "__compat_layer=WIN2000 ", "~X=3"], ["A=1", layer, "~X=3"], "in the place of one it has, any case"),
        (["__COMPAT_LAYER=WIN2000", "A=1", "__COMPAT_LAYER=NT4SP5"], ["A=1", layer], "one of two"),
        (["__COMPAT=1", "__COMPAT_LAYERS=2"], ["__COMPAT=1", layer, "__COMPAT_LAYERS=2"], "between a shorter and a longer name"),
        (["PATH=C:\\テスト", "ÄÖ=1"], ["PATH=C:\\テスト", layer, "ÄÖ=1"], "with text beyond ASCII"),
        ([], [layer], "in an empty block"),
    ]
    for entries, expected, what in set_cases:
        needed, copy = set_env(entries, "WINXPSP3")
        check(copy == unicode_block(expected) and needed * 2 == len(copy), "setenv: " + what, copy.hex())
        # Too little room by one character: the same number, and nothing past the room (ASan watches).
        check(set_env(entries, "WINXPSP3", capacity=needed - 1)[0] == needed, "setenv: %s, one character short" % what)
        # What it writes is what the readers find.
        check(find_env(copy.decode("utf-16-le").split("\0")[:-2] if entries else [layer]) == (True, "WINXPSP3"),
              "setenv: %s, found again" % what)
    check(set_env(["A=1"], "WINXPSP3", capacity=100, terminate=False)[0] == 0, "setenv: no block end within the limit")
    check(set_env(["A=1", "B=2"], "WINXPSP3", capacity=100, limit=5)[0] == 0, "setenv: a limit inside the block")
    check(driver.call("setenv", "-", "10", wide("WINXPSP3"), "10").startswith("needed=0 "), "setenv: no block at all")

    return report()


if __name__ == "__main__":
    sys.exit(main())
