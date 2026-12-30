#!/usr/bin/env python3
"""
exwbem_logfolder_hosttest.py -- the folder of WMI's logs in the registry
(modules/exwbem/exwbem_logfolder.c), on the build host, with a model of the registry
(exwbem_logfolder_hostdriver.c).

  * what Windows 2000's setup has entered -- with a variable, or with the folder it stands
    for; whatever the Windows folder is called, on whatever drive, in whatever language --
    becomes plain text with a backslash at its end, and is the same folder;
  * a folder somebody has chosen stays that folder;
  * what is right already is not written again, and neither is what has just been written;
  * without a folder, with something that is none, or with one that is too long, it is the usual
    one in the system folder;
  * the longest folder a path can have fits; without the key nothing happens; no key stays open.

"Right" is what Windows XP's wmic.exe asks for (CErrorLog::GetErrLogInfo): the type REG_SZ,
and a text the name of a file can be put behind.

Requires gcc with 32-bit support (gcc-multilib) and its sanitizer runtimes.

Usage:  python3 test/host/exwbem_logfolder_hosttest.py [--rounds N] [--seed N]
"""
import argparse
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hosttest_common import ROOT, LineDriver, build_driver, check, report, temporary_path    # noqa: E402

MODULE_FOLDER = os.path.join(ROOT, "modules", "exwbem")
SOURCES = [os.path.join(ROOT, "test", "host", "exwbem_logfolder_hostdriver.c")] + \
          [os.path.join(MODULE_FOLDER, name) for name in ("exwbem_logfolder.c", "exwbem.c")]
NOTHING, REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_MULTI_SZ = 0, 1, 2, 3, 4, 7
LONGEST = 260                                           # MAX_PATH
WINDOWS_FOLDERS = ["C:\\WINNT", "C:\\WINDOWS", "D:\\WINNT", "E:\\Windows 2000", "C:\\Fenêtres", "F:\\窓", "G:\\Система"]
CHOSEN_FOLDERS = ["D:\\Logs", "D:\\", "\\\\server\\share\\wmi", "C:\\Eigene Protokolle\\Größe", "E:\\ログ", "C:\\a b\\c.d"]


def raw(text, end="\0"):
    """A text as it stands in the registry."""
    return (text + end).encode("utf-16-le")


class Machine:
    def __init__(self, driver, windows_folder):
        self.driver, self.windows_folder, self.system_folder = driver, windows_folder, windows_folder + "\\System32"
        self.driver.call("FOLDERS", raw(self.windows_folder, ""), raw(self.system_folder, ""))
        self.driver.call("KEY", "1")

    def set_value(self, kind, data=b""):
        self.driver.call("VALUE", str(kind), data)

    def start(self):
        """The service starts; how often it has written, and what stands there now."""
        written, kind, data, open_keys = self.driver.call("START").split()
        check(open_keys == "0", "no key stays open")
        return int(written), int(kind), b"" if data == "-" else bytes.fromhex(data)

    def check_start(self, folder, writes, description):
        """After a start the value names `folder`, in the form Windows XP's programs read."""
        written, kind, data = self.start()
        check(kind == REG_SZ, "%s: plain text" % description, kind)
        # What is not written stays as it is, also without the end of its text: wmic.exe puts one there.
        check(data == raw(folder) or (writes == 0 and data == raw(folder, "")), "%s: the folder" % description,
              (data.decode("utf-16-le", "replace"), folder))
        check(written == writes, "%s: written %d times, not %d" % (description, written, writes))
        written, kind, again = self.start()
        check(written == 0 and kind == REG_SZ and again == data, "%s: the next start changes nothing" % description)

    @property
    def usual(self):
        return self.system_folder + "\\WBEM\\Logs\\"


def check_forms(machine):
    windows = machine.windows_folder
    for text in ("%SystemRoot%\\system32\\WBEM\\Logs", windows + "\\system32\\WBEM\\Logs"):
        folder = windows + "\\system32\\WBEM\\Logs\\"
        machine.set_value(REG_EXPAND_SZ, raw(text))
        machine.check_start(folder, 1, "as the setup has entered it")
        machine.set_value(REG_EXPAND_SZ, raw(text, ""))
        machine.check_start(folder, 1, "... without the end of the text")
        machine.set_value(REG_EXPAND_SZ, raw(text + "\\"))
        machine.check_start(folder, 1, "a variable's kind with a backslash")
    for chosen in CHOSEN_FOLDERS:
        without = chosen.rstrip("\\")
        machine.set_value(REG_SZ, raw(without))
        machine.check_start(without + "\\", 1, "a chosen folder")
        machine.set_value(REG_SZ, raw(without + "\\"))
        machine.check_start(without + "\\", 0, "a chosen folder with a backslash")
    machine.set_value(REG_SZ, raw("%SystemRoot%\\x"))
    machine.check_start("%SystemRoot%\\x\\", 1, "plain text has no variables")


def check_no_folder(machine):
    for kind, data in ((NOTHING, b""), (REG_SZ, b""), (REG_SZ, raw("")), (REG_SZ, b"\0"), (REG_EXPAND_SZ, raw("")), (REG_DWORD, bytes(4)),
                       (REG_BINARY, raw("C:\\Logs")), (REG_MULTI_SZ, raw("C:\\Logs\0")), (REG_SZ, raw("C:\\" + "x" * LONGEST))):
        machine.set_value(kind, data)
        machine.check_start(machine.usual, 1, "no folder (type %d, %d bytes)" % (kind, len(data)))
    machine.driver.call("FOLDERS", raw(machine.windows_folder, ""), b"")
    machine.set_value(NOTHING)
    check(machine.start() == (0, NOTHING, b""), "nor a system folder: nothing is written")


def check_lengths(machine):
    for length in range(LONGEST - 6, LONGEST):
        folder = "C:\\" + "y" * (length - 3)
        machine.set_value(REG_SZ, raw(folder))
        fits = length + 1 < LONGEST                     # with the backslash, and with the NUL behind it
        machine.check_start(folder + "\\" if fits else machine.usual, 1, "a folder of %d characters" % length)
        machine.set_value(REG_SZ, raw(folder[:-1] + "\\"))
        machine.check_start(folder[:-1] + "\\", 0, "... with its backslash")


def check_long_windows_folder(driver):
    machine = Machine(driver, "C:\\" + "w" * 60)
    for length in range(LONGEST - 6, LONGEST + 6):
        name = "x" * (length - len(machine.windows_folder) - 1)
        machine.set_value(REG_EXPAND_SZ, raw("%SystemRoot%\\" + name))
        machine.check_start(machine.windows_folder + "\\" + name + "\\" if length + 1 < LONGEST else machine.usual, 1,
                            "%d characters behind a variable" % length)


def check_no_key(machine):
    before = raw("%SystemRoot%\\system32\\WBEM\\Logs")
    machine.set_value(REG_EXPAND_SZ, before)
    machine.driver.call("KEY", "0")
    check(machine.start() == (0, REG_EXPAND_SZ, before), "without the key nothing happens")


def check_at_random(driver, rounds, chance):
    letters = "abcXYZ 019._-$%äß窓Ж"
    for _ in range(rounds):
        machine = Machine(driver, chance.choice(WINDOWS_FOLDERS))
        name = "".join(chance.choice(letters) for _ in range(chance.randint(1, 240)))
        folder = chance.choice("CDEF") + ":\\" + name + chance.choice(["", "\\"])
        kind = chance.choice([REG_SZ, REG_EXPAND_SZ])
        machine.set_value(kind, raw(folder, chance.choice(["", "\0"])))
        machine.check_start(folder.rstrip("\\") + "\\", 0 if kind == REG_SZ and folder.endswith("\\") else 1, "at random")


def main():
    options = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    options.add_argument("--rounds", type=int, default=5000)
    options.add_argument("--seed", type=int, default=random.randrange(1 << 30))
    options = options.parse_args()
    print("seed", options.seed)
    program = temporary_path("exwbem_logfolder_hostdriver")
    build_driver(program, SOURCES, include_dirs=[MODULE_FOLDER], target_32bit=True,
                 extra_flags=("-fshort-wchar", "-fms-extensions", "-Wno-unused-function", "-Wno-unused-const-variable", "-no-pie",
                              "-Wl,--unresolved-symbols=ignore-all"))
    driver = LineDriver(program)
    for windows_folder in WINDOWS_FOLDERS:
        for checks in (check_forms, check_no_folder, check_lengths, check_no_key):
            checks(Machine(driver, windows_folder))
    check_long_windows_folder(driver)
    check_at_random(driver, options.rounds, random.Random(options.seed))
    driver.process.stdin.close()
    check(driver.process.wait(timeout=60) == 0, "the driver ended without an error (sanitizers silent)")
    return report()


if __name__ == "__main__":
    sys.exit(main())
