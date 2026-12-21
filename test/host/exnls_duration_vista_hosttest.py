#!/usr/bin/env python3
"""
exnls_duration_vista_hosttest.py -- hold ExNls's GetDurationFormatEx to
Windows Vista's own code.

Windows Vista SP2's kernel32.dll and ntdll.dll (6.0.6002.18005, the user's
own files, never part of this repository) and the ExNls.dll the installer
ships run side by side in the CPU emulator. Vista's GetDurationFormatWorker
(kernel32 77EA1C85: the SYSTEMTIME's ticks, then ParseDuration and
NlsPadInt64ToUnicodeStr) is called directly with a picture (its locale node
is read only for the locale's own picture, which the on-target test
checks), its 64-bit arithmetic and _ui64tow bound to Vista's ntdll; ExNls's
GetDurationFormatEx (exnls_duration.c) is called for "en-US" with the same
arguments. Compared: the result, the last error and the whole buffer.

The pictures are runs of every unit letter (d, h, H, m, s, f -- f up to
eleven, the others up to 43), separators, quoted text with doubled quotes,
unclosed quotes, letters that are not units; the durations tick counts of
every size and SYSTEMTIMEs; the buffers measured, exactly the size, one
short, large. Set aside and checked on their own -- the deviations
exnls_duration.c's header describes:
  * a picture ending in literal text that exactly fills the buffer: Vista
    writes its NUL past the buffer and returns one more than its size;
    ExNls answers ERROR_INSUFFICIENT_BUFFER;
  * unit runs of 44 to 64 letters (Vista's stack buffer overflows): ExNls
    writes the zero-padded number.

Usage:  python3 test/host/exnls_duration_vista_hosttest.py [cases]
Environment: as exnls_findnls_vista_hosttest.py, and
    EXW_VISTA_NTDLL  Vista SP2's ntdll.dll (default /tmp/claude-0/vista/sys/ntdll.dll)
"""
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import exnls_findnls_vista_hosttest as findsuite  # noqa: E402
from hosttest_common import check, report  # noqa: E402

VISTA_NTDLL = os.environ.get("EXW_VISTA_NTDLL", "/tmp/claude-0/vista/sys/ntdll.dll")
VISTA_DURATION_WORKER = 0x77EA1C85          # kernel32 _GetDurationFormatWorker@32
VISTA_NTDLL_HELPERS = ("_allmul", "_aulldiv", "_aullrem", "_ui64tow")
UNCHANGED_ERROR = 0xDEADBEEF
ERROR_INSUFFICIENT_BUFFER = 122

PICTURE_PIECES = [":", ".", " ", ",", "-", "/", "'days'", "' h '", "'it''s'", "''", "'''", "x", "M", "D", "S",
                  "F", "y", "\u00e4", "\u0434", "\u65e5", "'f'", "'d'"]


class DurationHarness(findsuite.Harness):
    def __init__(self, sort_data):
        super().__init__(sort_data)
        em = self.em
        self.get_duration_format_ex = em.export(findsuite.EXNLS, "GetDurationFormatEx")
        em.load(VISTA_NTDLL)
        _, kernel32 = em.modules[findsuite.VISTA_KERNEL32.lower()]
        bound = set()
        for entry in kernel32.DIRECTORY_ENTRY_IMPORT:
            if entry.dll.decode().lower() != "ntdll.dll":
                continue
            for item in entry.imports:
                if item.name and item.name.decode() in VISTA_NTDLL_HELPERS:
                    em.write_u32(item.address, em.export(VISTA_NTDLL, item.name.decode()))
                    bound.add(item.name.decode())
        if bound != set(VISTA_NTDLL_HELPERS):
            raise SystemExit("Vista's kernel32 does not import %s" % sorted(set(VISTA_NTDLL_HELPERS) - bound))
        self.name = em.allocate(16)
        em.uc.mem_write(self.name, "en-US".encode("utf-16-le") + b"\0\0")
        self.node = em.allocate(0x80)          # read only for the locale's own picture

    def run(self, picture, ticks, time, size):
        em = self.em
        # Two NULs after the picture: Vista's first pass reads one character
        # past an unclosed quote's NUL.
        picture_address = em.scratch(picture.encode("utf-16-le") + b"\0\0\0\0")
        time_address = em.scratch(struct.pack("<8H", *time)) if time is not None else 0
        buffer = em.scratch(2 * max(size, 1) + 32)
        result = em.call(self.get_duration_format_ex, self.name, 0, time_address, ticks & 0xFFFFFFFF, ticks >> 32,
                         picture_address, buffer if size else 0, size)
        mine = (result, em.last_error, em.read(buffer, 2 * max(size, 1) + 32))
        em.uc.mem_write(buffer, b"\xCC" * (2 * max(size, 1) + 32))
        self.vista_error = UNCHANGED_ERROR
        result = em.call(VISTA_DURATION_WORKER, self.node, 0, time_address, ticks & 0xFFFFFFFF, ticks >> 32,
                         picture_address, buffer if size else 0, size)
        vista = (result, self.vista_error, em.read(buffer, 2 * max(size, 1) + 32))
        return mine, vista


def random_picture(rng, longest_run=43):
    pieces = []
    for _ in range(rng.randint(0, 7)):
        if rng.random() < 0.6:
            letter = rng.choice("dhHmsf")
            run = rng.choice([1, 1, 2, 2, 3, 4, 7, 9, 10, 11, rng.randint(1, longest_run)])
            if letter in "hH" and rng.random() < 0.3:
                pieces.append("".join(rng.choice("hH") for _ in range(run)))
            else:
                pieces.append(letter * run)
        else:
            pieces.append(rng.choice(PICTURE_PIECES))
    picture = "".join(pieces)
    if rng.random() < 0.05:
        picture += "'unclosed" + rng.choice(["", "h", "''"])
    return picture


def longest_unit_run(picture):
    """The longest run of one unit letter outside quoted text ('h' and 'H'
    are one letter): adjacent pieces of the same letter make one run."""
    longest, i = 0, 0
    while i < len(picture):
        letter = picture[i]
        if letter == "'":
            i += 1
            while i < len(picture) and picture[i] != "'":
                i += 1
            i += 1
            continue
        if letter in "dhHmsf":
            same = "hH" if letter in "hH" else letter
            start = i
            while i < len(picture) and picture[i] in same:
                i += 1
            longest = max(longest, i - start)
            continue
        i += 1
    return longest


def random_ticks(rng):
    choice = rng.random()
    if choice < 0.1:
        return 0
    if choice < 0.5:
        return rng.randint(0, 10 ** rng.randint(1, 13))
    if choice < 0.8:
        return rng.randint(0, 2 ** 63)
    return rng.choice([2 ** 64 - 1, 10 ** 7, 864000000000 - 1, 36000000000, 123456789])


def random_time(rng):
    return (rng.randint(0, 3000), rng.randint(0, 13), rng.randint(0, 7), rng.randint(0, 65535),
            rng.randint(0, 99), rng.randint(0, 99), rng.randint(0, 99), rng.randint(0, 9999))


def main():
    cases = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
    data = findsuite.Windows2000SortData(findsuite.W2K_NLS, findsuite.W2K_IDEOGRAPHS)
    harness = DurationHarness(data)
    rng = random.Random(20261221)
    differ = set_aside = compared = 0
    for _ in range(cases):
        picture = random_picture(rng)
        while longest_unit_run(picture) > 43:        # Vista's stack buffer would overflow
            picture = random_picture(rng)
        if rng.random() < 0.25:
            time, ticks = random_time(rng), 0
        else:
            time, ticks = None, random_ticks(rng)
        measured, _ = harness.run(picture, ticks, time, 0)
        for size in sorted({0, 200, max(measured[0], 0), max(measured[0] - 1, 0), max(measured[0] - 2, 0)}):
            mine, vista = harness.run(picture, ticks, time, size)
            if size and vista[0] > size:
                # Vista wrote its NUL past the buffer (exnls_duration.c's header).
                set_aside += 1
                if mine[:2] != (0, ERROR_INSUFFICIENT_BUFFER):
                    differ += 1
                    check(False, "%r %r into %d: the NUL must fit" % (picture, ticks if time is None else time,
                                                                      size), "ExNls %r" % (mine[:2],))
                continue
            compared += 1
            if mine != vista:
                differ += 1
                if differ <= 10:
                    check(False, "%r %r into %d" % (picture, ticks if time is None else time, size),
                          "ExNls %r, Vista %r" % (mine[:2] + (mine[2][:2 * max(mine[0], 0) + 2].decode(
                              "utf-16-le", "replace"),), vista[:2] + (vista[2][:2 * max(vista[0], 0) + 2].decode(
                                  "utf-16-le", "replace"),)))
    print("%d pictures: %d calls compared, %d set aside (Vista's NUL past the buffer); %d differ"
          % (cases, compared, set_aside, differ))
    check(differ == 0, "every call as Vista's GetDurationFormatWorker answers it", "%d differ" % differ)

    # Long runs, where Vista's stack buffer overflows: the zero-padded number.
    for run in (44, 50, 64):
        mine, _ = None, None
        em = harness.em
        picture = em.scratch(("h" * run).encode("utf-16-le") + b"\0\0")
        buffer = em.scratch(2 * 100)
        result = em.call(harness.get_duration_format_ex, harness.name, 0, 0, 36000000000 * 5 & 0xFFFFFFFF,
                         (36000000000 * 5) >> 32, picture, buffer, 100)
        text = em.read(buffer, 2 * result).decode("utf-16-le") if result else ""
        check(result == run + 1 and text == "0" * (run - 1) + "5\0", "a run of %d hours" % run, repr((result, text)))
    em = harness.em
    picture = em.scratch(("h" * 65).encode("utf-16-le") + b"\0\0")
    result = em.call(harness.get_duration_format_ex, harness.name, 0, 0, 0, 0, picture, 0, 0)
    check(result == 0 and em.last_error == 87, "a run of 65: ERROR_INVALID_PARAMETER", repr((result, em.last_error)))
    return report()


if __name__ == "__main__":
    sys.exit(main())
