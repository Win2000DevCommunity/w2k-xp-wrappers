#!/usr/bin/env python3
"""
exnls_ordinal_vista_hosttest.py -- hold ExNls's CompareStringOrdinal to
Windows Vista's own code.

Windows Vista SP2's kernel32.dll and ntdll.dll (6.0.6002.18005, the user's
own files, never part of this repository) and the ExNls.dll the installer
ships run side by side in the CPU emulator:

  * Vista's CompareStringOrdinal (kernel32 77E37C30) is called directly, its
    import of RtlCompareUnicodeStrings bound to Vista's ntdll (77F0BEF2),
    whose upper-case table pointer (Nls844UnicodeUpcaseTable, 77F9426C) is
    given Windows 2000's own table -- l_intl.nls's, the file every Windows
    2000 language edition carries (the user's own file);
  * ExNls's CompareStringOrdinal (exnls_ordinal.c) asks Windows 2000's
    ntdll for RtlUpcaseUnicodeChar, served here with that routine's rule
    (ntdll 5.0.2195 77F9DA38: below 'a' kept, 'a'..'z' minus 0x20, the rest
    through the same three-level table) over the same table.

Every case is run through both; compared: the result and the last error.
The strings mix ASCII, Latin-1, Greek, Cyrillic, Armenian, Georgian, the
Turkish i's, full-width letters, letters with no case, surrogates and NULs,
with counts of -1, exact, shorter, 0 and invalid ones; bIgnoreCase FALSE,
TRUE and other values; NULL strings.

Usage:  python3 test/host/exnls_ordinal_vista_hosttest.py [cases]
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

# Windows Vista SP2, from Microsoft's symbols.
VISTA_COMPARE_STRING_ORDINAL = 0x77E37C30       # kernel32 _CompareStringOrdinal@20
VISTA_UPCASE_TABLE_POINTER = 0x77F9426C         # ntdll _Nls844UnicodeUpcaseTable

UPCASE_TABLE_OFFSET = 4                          # l_intl.nls: WORD version, WORD size, the table
UNCHANGED_ERROR = 0xDEADBEEF

POOL = ("abcxyzABCXYZ019 _-.~"
        "\u00e9\u00c9\u00e0\u00c0\u00ff\u0178\u00df\u00b5\u00e6\u00c6"
        "\u03b1\u0391\u03c3\u03a3\u03c2\u0439\u0419\u0451\u0401\u0561\u0531"
        "\u10d0\u10a0\u0131\u0130\u0069\u0049"
        "\uff41\uff21\u3042\u4e00\uac00\u2160\u2170\u24d0\u24b6"
        "\ud800\udc00\udbff\udfff\u0000\uffff\u007f\u0080")


class OrdinalHarness(findsuite.Harness):
    def __init__(self, sort_data):
        super().__init__(sort_data)
        em = self.em
        self.compare_string_ordinal = em.export(findsuite.EXNLS, "CompareStringOrdinal")
        # Vista's ntdll, and kernel32's one import of it this suite runs.
        em.load(VISTA_NTDLL)
        ntdll_compare = em.export(VISTA_NTDLL, "RtlCompareUnicodeStrings")
        _, kernel32 = em.modules[findsuite.VISTA_KERNEL32.lower()]
        bound = 0
        for entry in kernel32.DIRECTORY_ENTRY_IMPORT:
            if entry.dll.decode().lower() != "ntdll.dll":
                continue
            for item in entry.imports:
                if item.name and item.name.decode() == "RtlCompareUnicodeStrings":
                    em.write_u32(item.address, ntdll_compare)
                    bound += 1
        if bound != 1:
            raise SystemExit("Vista's kernel32 does not import RtlCompareUnicodeStrings once")
        # Windows 2000's upper-case table, for both.
        l_intl = open(os.path.join(findsuite.W2K_NLS, "l_intl.nls"), "rb").read()
        self.upcase_words = struct.unpack_from("<%dH" % ((len(l_intl) - UPCASE_TABLE_OFFSET) // 2), l_intl,
                                               UPCASE_TABLE_OFFSET)
        table = em.allocate(len(l_intl))
        em.uc.mem_write(table, l_intl[UPCASE_TABLE_OFFSET:])
        em.write_u32(VISTA_UPCASE_TABLE_POINTER, table)
        harness = self

        @em.handle("NTDLL.DLL!RtlUpcaseUnicodeChar", 1)
        def upcase(em, character):
            return harness.windows2000_upcase(character & 0xFFFF)

    def windows2000_upcase(self, unit):
        """ntdll 5.0.2195 RtlUpcaseUnicodeChar (77F9DA38)."""
        if unit < 0x61:
            return unit
        if unit <= 0x7A:
            return unit - 0x20
        words = self.upcase_words
        offset = words[unit >> 8]
        offset = words[offset + ((unit >> 4) & 0xF)]
        return (unit + words[offset + (unit & 0xF)]) & 0xFFFF

    def run(self, first, first_count, second, second_count, ignore_case):
        em = self.em
        first_address = em.scratch(first.encode("utf-16-le", "surrogatepass") + b"\0\0") if first is not None else 0
        second_address = em.scratch(second.encode("utf-16-le", "surrogatepass") + b"\0\0") \
            if second is not None else 0
        result = em.call(self.compare_string_ordinal, first_address, first_count, second_address, second_count,
                         ignore_case)
        mine = (result, em.last_error)
        self.vista_error = UNCHANGED_ERROR
        result = em.call(VISTA_COMPARE_STRING_ORDINAL, first_address, first_count, second_address, second_count,
                         ignore_case)
        return mine, (result, self.vista_error)


def random_string(rng):
    return "".join(rng.choice(POOL) for _ in range(rng.randint(0, 8)))


def related(rng, text):
    choice = rng.random()
    if choice < 0.3:
        return text.swapcase()
    if choice < 0.45:
        return text.upper()
    if choice < 0.6 and text:
        i = rng.randrange(len(text))
        return text[:i] + rng.choice(POOL) + text[i + 1:]
    if choice < 0.7:
        return text + rng.choice(POOL)
    return text


def count_for(rng, text):
    choice = rng.random()
    if choice < 0.35 and "\0" not in text:
        return -1
    if choice < 0.75:
        return len(text)
    if choice < 0.85:
        return rng.randint(0, len(text))
    if choice < 0.95:
        return 0
    return rng.choice([-2, -100, -0x80000000])


def main():
    cases = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
    data = findsuite.Windows2000SortData(findsuite.W2K_NLS, findsuite.W2K_IDEOGRAPHS)
    harness = OrdinalHarness(data)
    rng = random.Random(20261221)
    differ = 0
    results = {}
    for _ in range(cases):
        first = random_string(rng)
        second = related(rng, first) if rng.random() < 0.7 else random_string(rng)
        ignore_case = rng.choice([0, 1, 1, 1, 0, 2, 0xFFFFFFFF]) if rng.random() < 0.1 else rng.choice([0, 1])
        first_count, second_count = count_for(rng, first), count_for(rng, second)
        if rng.random() < 0.02:
            first = None
        if rng.random() < 0.02:
            second = None
        mine, vista = harness.run(first, first_count, second, second_count, ignore_case)
        results[vista[0]] = results.get(vista[0], 0) + 1
        if mine != vista:
            differ += 1
            if differ <= 10:
                check(False, "%r (%d) %r (%d) ignore case %d" % (first, first_count, second, second_count,
                                                                ignore_case),
                      "ExNls %r, Vista %r" % (mine, vista))
    print("%d cases: Vista answered %s; %d differ" % (cases, ", ".join("%d x%d" % (k, v) for k, v in
                                                                     sorted(results.items())), differ))
    check(differ == 0, "every case as Vista's CompareStringOrdinal answers it", "%d differ" % differ)
    # The rule itself, on Windows 2000's table.
    for first, second, expected in [("abc", "ABC", 2), ("\u00e9", "\u00c9", 2), ("\u03c3", "\u03a3", 2),
                                    ("\u00df", "SS", 3), ("a", "b", 1), ("abc", "ab", 3), ("", "", 2)]:
        mine, vista = harness.run(first, -1, second, -1, 1)
        check(mine[0] == expected, "ignoring case: %r against %r is %d" % (first, second, expected),
              "ExNls %r (Vista %r)" % (mine, vista))
    return report()


if __name__ == "__main__":
    sys.exit(main())
