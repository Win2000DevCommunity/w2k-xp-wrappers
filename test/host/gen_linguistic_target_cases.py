#!/usr/bin/env python3
"""
gen_linguistic_target_cases.py -- write test/linguistic_cases.h: comparisons
and sort keys with Windows Vista's LINGUISTIC_IGNORECASE /
LINGUISTIC_IGNOREDIACRITIC, and the answers Windows Vista's own code gives on
Windows 2000's sort tables, for test/vistanlstest.c to hold ExNls to on
Windows 2000 itself.

The answers come from exnls_linguistic_vista_hosttest.py's harness: Vista
SP2's CompareStringWorker and LCMapStringWorker run in the CPU emulator over
the user's own Windows 2000 sortkey.nls / sorttbls.nls (see that file), and
ExNls must give the same answer there before a case is written. The cases
are drawn the same way as there, for locales whose sorting needs no optional
file (no Chinese, Japanese or Korean locale: their ideograph files come with
the East Asian language support, which a machine may or may not have), with
no NUL inside a string, and without the comparisons ExNls deliberately
answers otherwise than Vista (an expansion meeting a compression: see
modules/exnls/exnls_compare.c). The header holds only strings and numbers.

Usage:  python3 test/host/gen_linguistic_target_cases.py [comparisons-per-locale] [sort-keys-per-locale]
        (environment as for exnls_findnls_vista_hosttest.py)
"""
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import exnls_findnls_vista_hosttest as findsuite  # noqa: E402
import exnls_linguistic_vista_hosttest as suite  # noqa: E402
from gen_findnls_target_cases import wide_literal  # noqa: E402
from hosttest_common import ROOT  # noqa: E402

OUTPUT = os.path.join(ROOT, "test", "linguistic_cases.h")
LOCALES = [(0x00409, "en-US"), (0x0040A, "es-ES_tradnl"), (0x00C0A, "es-ES"), (0x0040E, "hu-HU"),
           (0x1040E, "hu-HU_technl"), (0x00405, "cs-CZ"), (0x0041B, "sk-SK"), (0x0041A, "hr-HR"),
           (0x00406, "da-DK"), (0x00414, "nb-NO"), (0x0041E, "th-TH"), (0x0042A, "vi-VN"), (0x00439, "hi-IN"),
           (0x10407, "de-DE_phoneb"), (0x0040C, "fr-FR"), (0x0041F, "tr-TR"), (0x00419, "ru-RU"),
           (0x0040D, "he-IL"), (0x00401, "ar-SA"), (0x00408, "el-GR")]
SORT_KEY_ROOM = 1024                 # the destination the target gives every key
UNCHANGED_ERROR = 0xDEADBEEF         # the sentinel both runs start with


def byte_literal(key):
    return '"' + "".join("\\x%02x" % b for b in key) + '"'


def main():
    comparisons_per_locale = int(sys.argv[1]) if len(sys.argv) > 1 else 24
    sort_keys_per_locale = int(sys.argv[2]) if len(sys.argv) > 2 else 8
    data = findsuite.Windows2000SortData(findsuite.W2K_NLS, findsuite.W2K_IDEOGRAPHS)
    harness = suite.LinguisticHarness(data)
    rng = random.Random(20261223)
    comparison_rows, sort_key_rows = [], []
    for lcid, name in LOCALES:
        pieces = suite.pieces_for(lcid, data)
        written = 0
        while written < comparisons_per_locale:
            first = suite.random_text(rng, pieces)
            second = suite.related_text(rng, first, lcid, data) if rng.random() < 0.7 else suite.random_text(rng, pieces)
            flags = suite.comparison_flags(rng)
            if "\0" in first + second or len(first + second) > 60 or not flags & suite.LINGUISTIC_FLAGS:
                continue
            if suite.expansion_meets_compression(first, lcid, data) or \
                    suite.expansion_meets_compression(second, lcid, data):
                continue
            first_count = -1 if rng.random() < 0.15 else len(first)
            second_count = -1 if rng.random() < 0.15 else len(second)
            mine, vista = harness.compare(lcid, name, flags, first, first_count, second, second_count)
            if mine != vista:
                raise SystemExit("ExNls differs from Vista on %05X %r %r: %r %r" % (lcid, first, second, mine, vista))
            comparison_rows.append("    { 0x%05X, L\"%s\", 0x%08X, %s, %d, %s, %d, %d, 0x%08X }," % (
                lcid, name, flags, wide_literal(first), first_count, wide_literal(second), second_count,
                vista[0], vista[1]))
            written += 1
        written = 0
        while written < sort_keys_per_locale:
            source = suite.random_text(rng, pieces) or "a"
            if "\0" in source:
                continue
            flags = suite.sort_key_flags(rng)
            source_count = -1 if rng.random() < 0.15 else len(source)
            mine, vista = harness.sort_key(lcid, name, flags, source, source_count, SORT_KEY_ROOM)
            if mine != vista:
                raise SystemExit("ExNls differs from Vista on %05X %r: %r %r" % (lcid, source, mine[:2], vista[:2]))
            length, error, room = vista
            if length <= 0:
                continue                     # refused flags: the comparisons hold those
            sort_key_rows.append("    { 0x%05X, L\"%s\", 0x%08X, %s, %d, %d, (const BYTE *)%s }," % (
                lcid, name, flags, wide_literal(source), source_count, length, byte_literal(room[:length])))
            written += 1
    with open(OUTPUT, "w", encoding="ascii", newline="\n") as out:
        out.write("/* linguistic_cases.h -- written by test/host/gen_linguistic_target_cases.py; do not edit.\n"
                  "   CompareStringEx and LCMapStringEx(LCMAP_SORTKEY) cases with LINGUISTIC_IGNORECASE /\n"
                  "   LINGUISTIC_IGNOREDIACRITIC and the answers Windows Vista SP2's own code gives on\n"
                  "   Windows 2000's sort tables (run in the CPU emulator, ExNls agreeing). lastError\n"
                  "   0xDEADBEEF means \"left alone\"; a key is given for a %d-byte destination. */\n"
                  % SORT_KEY_ROOM)
        out.write("typedef struct _LINGUISTIC_COMPARE_CASE {\n    DWORD locale;\n    const WCHAR *name;\n"
                  "    DWORD flags;\n    const WCHAR *first;\n    int firstCount;\n    const WCHAR *second;\n"
                  "    int secondCount;\n    int result;\n    DWORD lastError;\n} LINGUISTIC_COMPARE_CASE;\n\n")
        out.write("typedef struct _LINGUISTIC_SORTKEY_CASE {\n    DWORD locale;\n    const WCHAR *name;\n"
                  "    DWORD flags;\n    const WCHAR *source;\n    int sourceCount;\n    int keyLength;\n"
                  "    const BYTE *key;\n} LINGUISTIC_SORTKEY_CASE;\n\n")
        out.write("#define LINGUISTIC_ERROR_LEFT_ALONE 0x%08XUL\n" % UNCHANGED_ERROR)
        out.write("#define LINGUISTIC_SORT_KEY_ROOM    %d\n\n" % SORT_KEY_ROOM)
        out.write("static const LINGUISTIC_COMPARE_CASE g_linguisticCompareCases[] = {\n")
        out.write("\n".join(comparison_rows))
        out.write("\n};\n\nstatic const LINGUISTIC_SORTKEY_CASE g_linguisticSortKeyCases[] = {\n")
        out.write("\n".join(sort_key_rows))
        out.write("\n};\n")
    print("wrote %d comparisons and %d sort keys to %s" % (len(comparison_rows), len(sort_key_rows), OUTPUT))


if __name__ == "__main__":
    main()
