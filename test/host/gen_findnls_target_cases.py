#!/usr/bin/env python3
"""
gen_findnls_target_cases.py -- write test/findnls_cases.h: FindNLSString
cases with the answers Windows Vista's own search code gives on Windows
2000's sort tables, for test/vistanlstest.c to hold ExNls to on Windows 2000
itself.

The answers come from exnls_findnls_vista_hosttest.py's harness: Vista SP2's
FindNLSStringWorker run in the CPU emulator over the user's own Windows 2000
sortkey.nls / sorttbls.nls (see that file). The cases are drawn the same way
as there, for locales whose sorting needs no optional file (no Chinese,
Japanese or Korean locale: their ideograph files come with the East Asian
language support, which a machine may or may not have), and the one
difference by design (NORM_IGNORENONSPACE with an expansion character) is
left out. The header holds only strings and numbers.

Usage:  python3 test/host/gen_findnls_target_cases.py [cases-per-locale]
        (environment as for exnls_findnls_vista_hosttest.py)
"""
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import exnls_findnls_vista_hosttest as harness_module  # noqa: E402
from hosttest_common import ROOT  # noqa: E402

OUTPUT = os.path.join(ROOT, "test", "findnls_cases.h")
LOCALES = [0x0409, 0x040A, 0x0C0A, 0x040E, 0x1040E, 0x0405, 0x041B, 0x041A, 0x0406, 0x0414, 0x041E, 0x042A,
           0x0439, 0x10407, 0x040C, 0x041F, 0x0419, 0x040D, 0x0401, 0x0408]
UNCHANGED_ERROR = 0xDEADBEEF        # the sentinel both runs start with


def wide_literal(text):
    if not text:
        return 'L""'
    return 'L"' + "".join("\\x%04X\" L\"" % ord(c) if not (0x20 <= ord(c) < 0x7F) or c in '"\\?' else c
                          for c in text).replace('" L""', '"') + '"'


def main():
    cases_per_locale = int(sys.argv[1]) if len(sys.argv) > 1 else 30
    data = harness_module.Windows2000SortData(harness_module.W2K_NLS, harness_module.W2K_IDEOGRAPHS)
    harness = harness_module.Harness(data)
    rng = random.Random(20261222)
    rows = []
    for lcid in LOCALES:
        table = data.weights(lcid)
        tokens = harness_module.tokens_for(lcid, data)
        written = 0
        while written < cases_per_locale:
            flags, source, source_count, value, value_count = harness_module.random_case(rng, tokens, lcid, data)
            if "\0" in source + value or harness_module.expands_under_ignorenonspace(flags, source + value, table):
                continue
            mine, vista = harness.run(lcid, flags, source, source_count, value, value_count)
            if mine != vista:
                raise SystemExit("ExNls differs from Vista on %05X %r %r: %r %r" % (lcid, source, value, mine, vista))
            result, found, error = vista
            rows.append("    { 0x%05X, 0x%08X, %s, %d, %s, %d, %d, %d, 0x%08X }," % (
                lcid, flags, wide_literal(source), source_count, wide_literal(value), value_count, result,
                found if result != -1 else -1, error))
            written += 1
    with open(OUTPUT, "w", encoding="ascii", newline="\n") as out:
        out.write("/* findnls_cases.h -- written by test/host/gen_findnls_target_cases.py; do not edit.\n"
                  "   FindNLSString cases and the answers Windows Vista SP2's own search code gives\n"
                  "   on Windows 2000's sort tables (run in the CPU emulator). found is -1 where the\n"
                  "   call leaves *pcchFound alone; lastError 0xDEADBEEF means \"left alone\". */\n")
        out.write("typedef struct _FINDNLS_CASE {\n    DWORD locale;\n    DWORD flags;\n    const WCHAR *source;\n"
                  "    int sourceCount;\n    const WCHAR *value;\n    int valueCount;\n    int result;\n"
                  "    int found;\n    DWORD lastError;\n} FINDNLS_CASE;\n\n")
        out.write("#define FINDNLS_ERROR_LEFT_ALONE 0x%08XUL\n\n" % UNCHANGED_ERROR)
        out.write("static const FINDNLS_CASE g_findNlsCases[] = {\n")
        out.write("\n".join(rows))
        out.write("\n};\n")
    print("wrote %d cases to %s" % (len(rows), OUTPUT))


if __name__ == "__main__":
    main()
