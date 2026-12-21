#!/usr/bin/env python3
"""
exnls_linguistic_vista_hosttest.py -- hold ExNls's CompareStringEx and
LCMapStringEx to Windows Vista's own code for the flags Vista added:
LINGUISTIC_IGNORECASE, LINGUISTIC_IGNOREDIACRITIC and NORM_LINGUISTIC_CASING.

Windows 2000 refuses those flags; ExNls serves them with ports of Vista SP2's
LongCompareStringW (exnls_compare.c) and MapSortKey (exnls_sortkey.c) over
Windows 2000's own sort tables, and checks every request's flags as Vista's
CompareStringWorker / LCMapStringWorker do (exnls_linguistic.c). This suite
runs the shipped ExNls.dll and Vista SP2's kernel32.dll 6.0.6002.18005 (the
user's own file, never part of this repository) side by side in the CPU
emulator, both sorting with Windows 2000's sortkey.nls, sorttbls.nls and
ideograph files (the user's own files), laid out for each as the find suite
(exnls_findnls_vista_hosttest.py) describes, plus what comparisons and sort
keys read beyond a search:

  * the locale node's LocaleId (+0) and flags (+0x38: 0x4000 marks the Korean
    sort, which Windows 2000 applies to every Korean locale), and its
    reverse-diacritic flag (+0x2C, set for the locales sorttbls.nls lists);
  * Vista's Korean script order, inline in its table block (pTblPtrs + 0xC8),
    built by Vista's own InitKoreanWeights (77E14A9C) -- the same order
    Windows 2000's InitKoreanWeights derives from sorttbls.nls -- and the
    expansion table MapSortKey reads for the Korean sort (pTblPtrs + 0x224),
    which on Windows 2000's data is the one expansion table there is.

Compared, case by case:

  comparisons   CompareStringEx (ExNls) against CompareStringWorker (77E39C52,
                which takes its fast paths and calls LongCompareStringW): the
                result and the last error, for every request with a linguistic
                flag; for every other request, only whether the flags are
                accepted (ExNls then hands the request, unchanged, to Windows
                2000's own CompareStringW, which this suite does not run);
  sort keys     LCMapStringEx(LCMAP_SORTKEY with a linguistic flag) against
                LCMapStringWorker (77E3B42D, which calls MapSortKey and
                reverses the bytes for LCMAP_BYTEREV): the result, the last
                error and the whole destination buffer, with room to spare,
                exactly the room, one byte short, and none (measuring);
  flag checks   LCMapStringEx with any flags against LCMapStringWorker's own
                checks: Vista's worker is stopped where its checks end
                (77E3B541), and must have refused exactly what ExNls refused.

A comparison in which an expansion character sorts as characters that begin
a compression (Vietnamese U+00FE "thorn", "th") is held to consistency
instead -- each string equal to itself, the two orders opposite -- because
Vista reads past its expansion buffer there (exnls_compare.c's header); the
port's own answers for it are checked at the end. Strings are drawn from
each locale's compressions, expansions, kana with their marks, combining
marks, symbols and letters whose twin differs only in diacritic or case on
either side of the flags' reach; some are long (a key of more than 0x40
characters is built on the process heap, by both) and some hold a NUL.

Usage:  python3 test/host/exnls_linguistic_vista_hosttest.py [cases-per-locale]
Environment: as exnls_findnls_vista_hosttest.py (EXW_VISTA_KERNEL32, EXW_W2K_NLS,
             EXW_W2K_IDEOGRAPHS, EXW_EXNLS).
"""
import os
import random
import struct
import sys

import unicorn

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import exnls_findnls_vista_hosttest as findsuite  # noqa: E402
from pe_emulator import TEB_BASE, EmulationStopped  # noqa: E402
from hosttest_common import check, report  # noqa: E402

# Windows Vista SP2 kernel32 6.0.6002.18005, from Microsoft's symbols.
VISTA_COMPARE_WORKER = 0x77E39C52       # _CompareStringWorker@36
VISTA_MAP_WORKER = 0x77E3B42D           # _LCMapStringWorker@36
VISTA_MAP_CHECKS_PASSED = 0x77E3B541    # LCMapStringWorker, right after its flag checks
VISTA_INIT_KOREAN_WEIGHTS = 0x77E14A9C  # _InitKoreanWeights@0: the order at pTblPtrs + 0xC8
VISTA_TABLE_BLOCK_SIZE = 0x300          # pTblPtrs's block, past +0x224
VISTA_KOREAN_EXPANSIONS = 0x224         # MapSortKey's expansion table for the Korean sort
VISTA_NODE_REVERSE_DIACRITICS = 0x2C
VISTA_NODE_FLAGS = 0x38
VISTA_NODE_KOREAN_SORT = 0x4000

TEB_PROCESS_ENVIRONMENT_BLOCK = 0x30
PEB_PROCESS_HEAP = 0x18
VISTA_PROCESS_HEAP = 0x00150000         # the handle the stand-in heap answers to
HEAP_ZERO_MEMORY = 0x8

NATIVE_LCMAPSTRINGW = 1104              # kernel32's ordinal-only alias of Windows 2000's LCMapStringW
WINDOWS_2000_SERVED = 0x2000            # what the stand-in for that routine answers
KOREAN_LANGUAGE = 0x0412

ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, ERROR_INVALID_FLAGS = 122, 87, 1004

# Comparison and mapping flags (winnls.h).
NORM_IGNORECASE, NORM_IGNORENONSPACE, NORM_IGNORESYMBOLS = 0x1, 0x2, 0x4
LINGUISTIC_IGNORECASE, LINGUISTIC_IGNOREDIACRITIC = 0x10, 0x20
NORM_IGNOREKANATYPE, NORM_IGNOREWIDTH, SORT_STRINGSORT = 0x10000, 0x20000, 0x1000
NORM_LINGUISTIC_CASING, LOCALE_USE_CP_ACP = 0x08000000, 0x40000000
LCMAP_LOWERCASE, LCMAP_UPPERCASE, LCMAP_SORTKEY, LCMAP_BYTEREV = 0x100, 0x200, 0x400, 0x800
LCMAP_HIRAGANA, LCMAP_KATAKANA, LCMAP_HALFWIDTH, LCMAP_FULLWIDTH = 0x100000, 0x200000, 0x400000, 0x800000
LCMAP_LINGUISTIC_CASING, LCMAP_SIMPLIFIED_CHINESE, LCMAP_TRADITIONAL_CHINESE = 0x1000000, 0x2000000, 0x4000000
LINGUISTIC_FLAGS = LINGUISTIC_IGNORECASE | LINGUISTIC_IGNOREDIACRITIC

# The locales compared: each sort Windows 2000 has a reason to treat apart
# (French's reversed diacritics, compressions, Hungarian's doubled ones,
# expansions, Thai and Indic marks, kana, Korean, the ideograph sorts).
LOCALES = [
    (0x00409, "en-US"), (0x0040C, "fr-FR"), (0x00C0C, "fr-CA"), (0x0041F, "tr-TR"), (0x0040E, "hu-HU"),
    (0x1040E, "hu-HU_technl"), (0x0040A, "es-ES_tradnl"), (0x00C0A, "es-ES"), (0x00405, "cs-CZ"),
    (0x0041B, "sk-SK"), (0x0041A, "hr-HR"), (0x00406, "da-DK"), (0x00414, "nb-NO"), (0x0041E, "th-TH"),
    (0x0042A, "vi-VN"), (0x00439, "hi-IN"), (0x00449, "ta-IN"), (0x10407, "de-DE_phoneb"),
    (0x0042C, "az-Latn-AZ"), (0x00419, "ru-RU"), (0x0040D, "he-IL"), (0x00401, "ar-SA"),
    (0x00411, "ja-JP"), (0x00412, "ko-KR"), (0x00804, "zh-CN"), (0x00404, "zh-TW"),
    (0x20804, "zh-CN_stroke"), (0x30404, "zh-TW_pronun"),
]
LOCALES_WITH_IDEOGRAPH_FILES = {0x00411, 0x00412, 0x00804, 0x00404, 0x20804, 0x30404}

# What strings are made of, beyond the find suite's pieces: symbols and
# punctuation (the word sort's special weights), digits, Hangul.
SYMBOLS = "!#$%&*+,/:;<=>?@[\\]^_`{|}~0123456789\u00a0\u2010\u2013\u2019\u00b4\u02c6\uff0d"
HANGUL = "\uac00\uac01\uac1c\ub098\ud7a3\u3131\u314f\u1100\u1161"
# Letters that differ from a twin only in diacritic or case weight, on both
# sides of the linguistic flags' reach (script members up to 0x14): Arabic
# (0x13) and Devanagari (0x14) diacritics, which the flags neutralize;
# Bengali, Gurmukhi (diacritics) and Georgian (case), which they do not;
# Hangul jamo and their compatibility, circled and halfwidth forms.
TWINS = [("\u0915", "\u0958"), ("\u0916", "\u0959"), ("\u09a1", "\u09dc"), ("\u09a2", "\u09dd"),
         ("\u0a16", "\u0a59"), ("\u10a0", "\u10d0"), ("\u10a1", "\u10d1"), ("\u0621", "\u0624"),
         ("\u0622", "\u0627"), ("\u3131", "\u1100"), ("\u3200", "\u3260"), ("\u11a8", "\u3131"),
         ("\u320e", "\uac00"), ("\u0e2b", "\u0e87")]
TWIN_OF = {}
for _first, _second in TWINS:
    TWIN_OF[_first], TWIN_OF[_second] = _second, _first


# --------------------------------------------------------------- the emulator
class LinguisticHarness(findsuite.Harness):
    """The find suite's harness, with what comparisons and sort keys read."""

    def __init__(self, sort_data):
        self.reverse_diacritic_locales = set(_reverse_diacritic_locales(sort_data.sorttbls_file))
        self.stop_at_map_checks = False
        super().__init__(sort_data)
        em = self.em
        self.compare_string_ex = em.export(findsuite.EXNLS, "CompareStringEx")
        self.lcmap_string_ex = em.export(findsuite.EXNLS, "LCMapStringEx")
        self.name_addresses = {}

        @em.handle("KERNEL32.DLL!#%d" % NATIVE_LCMAPSTRINGW, 6)
        def native_lcmap(em, lcid, flags, source, source_count, destination, destination_count):
            return WINDOWS_2000_SERVED

        harness = self

        def stop_where_checks_end(uc, address, size, user_data):
            if harness.stop_at_map_checks:
                em.stop_requested = True
                uc.emu_stop()
        em.uc.hook_add(unicorn.UC_HOOK_CODE, stop_where_checks_end,
                       begin=VISTA_MAP_CHECKS_PASSED, end=VISTA_MAP_CHECKS_PASSED)

    def _prepare_vista(self):
        """Vista's table block, larger than a search needs: the Korean order
        at +0xC8 (Vista's InitKoreanWeights writes it there, with ntdll's
        memset) and the Korean sort's expansion table at +0x224."""
        em = self.em

        @em.handle("NTDLL.DLL!memset", 3, stdcall=False)
        def vista_memset(em, target, value, size):
            em.uc.mem_write(target, bytes([value & 0xFF]) * size)
            return target

        # A sort key of more than 0x40 characters is built on the process
        # heap, by both: Vista's MapSortKey reaches it through TEB -> PEB ->
        # ProcessHeap and RtlAllocateHeap, ExNls through HeapAlloc. Blocks
        # are recycled, so that hundreds of thousands of keys fit.
        heap = RecyclingHeap(em)
        process_environment_block = em.allocate(0x100)
        em.write_u32(TEB_BASE + TEB_PROCESS_ENVIRONMENT_BLOCK, process_environment_block)
        em.write_u32(process_environment_block + PEB_PROCESS_HEAP, VISTA_PROCESS_HEAP)

        @em.handle("NTDLL.DLL!RtlAllocateHeap", 3)
        def vista_allocate(em, heap_handle, flags, size):
            return heap.allocate(size, flags & HEAP_ZERO_MEMORY) if heap_handle == VISTA_PROCESS_HEAP else 0

        @em.handle("NTDLL.DLL!RtlFreeHeap", 3)
        def vista_free(em, heap_handle, flags, block):
            return heap.free(block) if heap_handle == VISTA_PROCESS_HEAP else False

        @em.handle("KERNEL32.DLL!HeapAlloc", 3)
        def heap_alloc(em, heap_handle, flags, size):
            return heap.allocate(size, flags & HEAP_ZERO_MEMORY)

        @em.handle("KERNEL32.DLL!HeapFree", 3)
        def heap_free(em, heap_handle, flags, block):
            return heap.free(block)
        table_pointers = em.allocate(VISTA_TABLE_BLOCK_SIZE)
        expansions = em.allocate(4 * len(self.data.expansions))
        for i, (first, second) in enumerate(self.data.expansions):
            em.uc.mem_write(expansions + 4 * i, struct.pack("<HH", first, second))
        em.write_u32(table_pointers + 0xB0, expansions)
        em.write_u32(table_pointers + VISTA_KOREAN_EXPANSIONS, expansions)
        em.write_u32(findsuite.VISTA_TABLE_POINTERS, table_pointers)
        em.write_u32(findsuite.VISTA_TABLE_VERSION, findsuite.VISTA_OLD_TABLE_VERSION)
        em.call(VISTA_INIT_KOREAN_WEIGHTS)

    def vista_node(self, lcid):
        fresh = lcid not in self.nodes
        node = super().vista_node(lcid)
        if fresh:
            em = self.em
            em.uc.mem_write(node, struct.pack("<H", lcid & 0xFFFF))
            if lcid in self.reverse_diacritic_locales:
                em.write_u32(node + VISTA_NODE_REVERSE_DIACRITICS, 1)
            if (lcid & 0xFFFF) == KOREAN_LANGUAGE:
                em.write_u32(node + VISTA_NODE_FLAGS, VISTA_NODE_KOREAN_SORT)
        return node

    def name(self, locale_name):
        if locale_name not in self.name_addresses:
            self.name_addresses[locale_name] = self.em.allocate(2 * len(locale_name) + 2)
            self.em.uc.mem_write(self.name_addresses[locale_name], locale_name.encode("utf-16-le") + b"\0\0")
        return self.name_addresses[locale_name]

    @staticmethod
    def signed(value):
        return value - (1 << 32) if value & 0x80000000 else value

    # One comparison, both ways: (result, last error).
    def compare(self, lcid, locale_name, flags, first, first_count, second, second_count):
        em = self.em
        first_address = em.scratch(first.encode("utf-16-le") + b"\0\0")
        second_address = em.scratch(second.encode("utf-16-le") + b"\0\0")
        result = em.call(self.compare_string_ex, self.name(locale_name), flags, first_address, first_count,
                         second_address, second_count, 0, 0, 0)
        mine = (result, em.last_error)
        self.vista_error = 0xDEADBEEF
        result = em.call(VISTA_COMPARE_WORKER, self.vista_node(lcid), flags, first_address, first_count,
                         second_address, second_count, 0, 0, 0)
        return mine, (result, self.vista_error)

    # One sort key, both ways: (result, last error, the destination's bytes).
    def sort_key(self, lcid, locale_name, flags, source, source_count, capacity):
        em = self.em
        source_address = em.scratch(source.encode("utf-16-le") + b"\0\0")
        destination = em.scratch(max(capacity, 1) + 16)
        result = em.call(self.lcmap_string_ex, self.name(locale_name), flags, source_address, source_count,
                         destination if capacity else 0, capacity, 0, 0, 0)
        mine = (self.signed(result), em.last_error, em.read(destination, max(capacity, 1) + 16))
        em.uc.mem_write(destination, b"\xCC" * (max(capacity, 1) + 16))
        self.vista_error = 0xDEADBEEF
        result = em.call(VISTA_MAP_WORKER, self.vista_node(lcid), flags, source_address, source_count,
                         destination if capacity else 0, capacity, 0, 0, 0)
        vista = (self.signed(result), self.vista_error, em.read(destination, max(capacity, 1) + 16))
        return mine, vista

    # Whether LCMapStringEx's checks pass, both ways: (accepted, last error).
    def map_checks(self, lcid, locale_name, flags, source, source_count, destination_kind, destination_count):
        em = self.em
        source_address = em.scratch(source.encode("utf-16-le") + b"\0\0") if source is not None else 0
        if destination_kind == "same":
            destination = source_address
        elif destination_kind == "none":
            destination = 0
        else:
            destination = em.scratch(max(destination_count, 2) * 2 + 16)
        result = em.call(self.lcmap_string_ex, self.name(locale_name), flags, source_address, source_count,
                         destination, destination_count, 0, 0, 0)
        mine_accepted = result != 0 or em.last_error not in (ERROR_INVALID_PARAMETER, ERROR_INVALID_FLAGS)
        mine = (mine_accepted, None if mine_accepted else em.last_error)
        self.vista_error = 0xDEADBEEF
        self.stop_at_map_checks = True
        try:
            em.call(VISTA_MAP_WORKER, self.vista_node(lcid), flags, source_address, source_count,
                    destination, destination_count, 0, 0, 0)
            vista = (False, self.vista_error)
        except EmulationStopped:
            vista = (True, None)
        finally:
            self.stop_at_map_checks = False
        return mine, vista


class RecyclingHeap:
    """Heap blocks for the two sort-key builders, reused once freed (the
    emulator's own heap never reuses a block). A block freed twice, or never
    handed out, fails the run."""

    def __init__(self, emulator):
        self.em = emulator
        self.free_blocks = {}          # rounded size -> [addresses]
        self.live_blocks = {}          # address -> rounded size

    def allocate(self, size, zero):
        rounded = (max(size, 1) + 15) & ~15
        pool = self.free_blocks.get(rounded)
        block = pool.pop() if pool else self.em.allocate(rounded, zero=False)
        self.em.uc.mem_write(block, (b"\0" if zero else b"\xCD") * rounded)
        self.live_blocks[block] = rounded
        return block

    def free(self, block):
        if block == 0:
            return True
        if block not in self.live_blocks:
            raise AssertionError("heap block 0x%08x freed but not live" % block)
        self.free_blocks.setdefault(self.live_blocks.pop(block), []).append(block)
        return True


def _reverse_diacritic_locales(sorttbls):
    """sorttbls.nls's first table: the locales whose diacritics sort from the
    end of the string (Windows 2000's GetDefaultSortTablesFileInfo)."""
    count = struct.unpack_from("<I", sorttbls, 0)[0]
    return struct.unpack_from("<%dI" % count, sorttbls, 4)


# --------------------------------------------------------------- the cases
def expansion_meets_compression(text, lcid, data, depth=0):
    """True when an expansion character of `text` sorts as characters that
    begin a compression of the locale (Vietnamese: U+00FE "thorn" is "th",
    and "th" is a letter of its own). Vista's comparison then reads past its
    expansion buffer, into its other variables (exnls_compare.c's header):
    its answer is not a property of the strings -- a string can compare less
    than itself -- so these comparisons are held to consistency instead."""
    if lcid not in data.compressions or depth > 4:
        return False
    table = data.weights(lcid)
    for character in text:
        weight = table[ord(character)]
        if (weight >> 8) & 0xFF != 2:
            continue
        expanded = "".join(chr(c) for c in data.expansions[weight & 0xFF])
        if any((table[ord(c)] >> 24) & 0xC0 for c in expanded):
            return True
        if expansion_meets_compression(expanded, lcid, data, depth + 1):
            return True
    return False


def pieces_for(lcid, data):
    pieces = findsuite.tokens_for(lcid, data) + list(SYMBOLS) + list(TWIN_OF)
    if (lcid & 0xFFFF) == KOREAN_LANGUAGE:
        pieces += list(HANGUL)
    return pieces


def related_text(rng, text, lcid, data):
    """A string that may compare equal to `text`: the find suite's
    perturbations, now and then with letters swapped for their twins."""
    related = findsuite.perturb(rng, text, lcid, data)
    if rng.random() < 0.3:
        related = "".join(TWIN_OF.get(c, c) if rng.random() < 0.6 else c for c in related)
    return related


def random_text(rng, pieces, longest=12):
    """Mostly a short string; now and then a long one (a sort key of more
    than 0x40 characters is built on the heap, not on the stack), or one
    with a NUL inside it (a counted string goes on past it)."""
    choice = rng.random()
    if choice < 0.06:
        return "".join(rng.choice(pieces) for _ in range(rng.randint(30, 90)))[:rng.randint(65, 200)]
    if choice < 0.09:
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(1, 6)))[:longest]
        at = rng.randint(0, len(text))
        return text[:at] + "\0" + text[at:]
    return "".join(rng.choice(pieces) for _ in range(rng.randint(0, 6)))[:longest]


def comparison_flags(rng):
    """Mostly a request with a linguistic flag; now and then any flags, to
    hold the checks to Vista's."""
    flags = rng.choice([LINGUISTIC_IGNORECASE, LINGUISTIC_IGNOREDIACRITIC, LINGUISTIC_FLAGS])
    for _ in range(rng.randint(0, 3)):
        flags |= rng.choice([NORM_IGNORECASE, NORM_IGNORENONSPACE, NORM_IGNORESYMBOLS, NORM_IGNOREKANATYPE,
                             NORM_IGNOREWIDTH, SORT_STRINGSORT, NORM_LINGUISTIC_CASING, LOCALE_USE_CP_ACP])
    if rng.random() < 0.1:
        flags &= ~LINGUISTIC_FLAGS
    if rng.random() < 0.05:
        flags |= 1 << rng.randrange(32)
    return flags


def sort_key_flags(rng):
    flags = LCMAP_SORTKEY | rng.choice([LINGUISTIC_IGNORECASE, LINGUISTIC_IGNOREDIACRITIC, LINGUISTIC_FLAGS])
    for _ in range(rng.randint(0, 3)):
        flags |= rng.choice([NORM_IGNORECASE, NORM_IGNORENONSPACE, NORM_IGNORESYMBOLS, NORM_IGNOREKANATYPE,
                             NORM_IGNOREWIDTH, SORT_STRINGSORT, NORM_LINGUISTIC_CASING, LOCALE_USE_CP_ACP,
                             LCMAP_BYTEREV])
    return flags


MAPPING_FLAG_CHOICES = [NORM_IGNORECASE, NORM_IGNORENONSPACE, NORM_IGNORESYMBOLS, LINGUISTIC_IGNORECASE,
                        LINGUISTIC_IGNOREDIACRITIC, NORM_IGNOREKANATYPE, NORM_IGNOREWIDTH, SORT_STRINGSORT,
                        NORM_LINGUISTIC_CASING, LOCALE_USE_CP_ACP, LCMAP_LOWERCASE, LCMAP_UPPERCASE,
                        LCMAP_SORTKEY, LCMAP_BYTEREV, LCMAP_HIRAGANA, LCMAP_KATAKANA, LCMAP_HALFWIDTH,
                        LCMAP_FULLWIDTH, LCMAP_LINGUISTIC_CASING, LCMAP_SIMPLIFIED_CHINESE,
                        LCMAP_TRADITIONAL_CHINESE]


def mapping_check_case(rng, pieces):
    flags = 0
    for _ in range(rng.randint(0, 4)):
        flags |= rng.choice(MAPPING_FLAG_CHOICES)
    if rng.random() < 0.05:
        flags |= 1 << rng.randrange(32)
    source = random_text(rng, pieces) or "a"
    source_count = rng.choice([len(source), len(source), -1, -2, 0])
    destination_kind = rng.choice(["buffer", "buffer", "buffer", "none", "same"])
    destination_count = rng.choice([0, 64, 64, -1])
    if rng.random() < 0.03:
        source = None
    return flags, source, source_count, destination_kind, destination_count


def main():
    cases_per_locale = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
    data = findsuite.Windows2000SortData(findsuite.W2K_NLS, findsuite.W2K_IDEOGRAPHS)
    harness = LinguisticHarness(data)
    rng = random.Random(20261221)
    totals = {"comparisons": 0, "sort keys": 0, "flag checks": 0, "set aside": 0}
    for lcid, locale_name in LOCALES:
        if lcid in LOCALES_WITH_IDEOGRAPH_FILES and lcid not in data.ideographs:
            continue
        pieces = pieces_for(lcid, data)
        failures = {"comparisons": 0, "sort keys": 0, "flag checks": 0}

        def note(kind, description, details):
            failures[kind] += 1
            if failures[kind] <= 6:
                check(False, "locale %05X (%s) %s: %s" % (lcid, locale_name, kind, description), details)

        for _ in range(cases_per_locale):
            # A comparison: two related strings, or two unrelated ones.
            first = random_text(rng, pieces)
            second = related_text(rng, first, lcid, data) if rng.random() < 0.7 else random_text(rng, pieces)
            flags = comparison_flags(rng)
            first_count = -1 if rng.random() < 0.15 else len(first)
            second_count = -1 if rng.random() < 0.15 else len(second)
            mine, vista = harness.compare(lcid, locale_name, flags, first, first_count, second, second_count)
            totals["comparisons"] += 1
            if flags & LINGUISTIC_FLAGS and mine[1] != ERROR_INVALID_FLAGS and \
                    (expansion_meets_compression(first, lcid, data) or expansion_meets_compression(second, lcid, data)):
                # Held to consistency: each string equal to itself, and the
                # two orders the reverse of each other.
                totals["set aside"] += 1
                reverse, _ = harness.compare(lcid, locale_name, flags, second, second_count, first, first_count)
                itself, _ = harness.compare(lcid, locale_name, flags, first, first_count, first, first_count)
                if mine[0] + reverse[0] != 4 or itself[0] != 2:
                    note("comparisons", "flags %08X %r (%d) %r (%d), set aside" % (flags, first, first_count,
                                                                                   second, second_count),
                         "ExNls %r, the other way round %r, the first string with itself %r"
                         % (mine, reverse, itself))
            elif flags & LINGUISTIC_FLAGS or mine[1] == ERROR_INVALID_FLAGS or vista[1] == ERROR_INVALID_FLAGS:
                if mine != vista:
                    note("comparisons", "flags %08X %r (%d) %r (%d)" % (flags, first, first_count, second,
                                                                       second_count),
                         "ExNls %r, Vista %r" % (mine, vista))

            # A sort key, with each kind of room.
            source = random_text(rng, pieces) or "a"
            flags = sort_key_flags(rng)
            source_count = -1 if rng.random() < 0.15 else len(source)
            measured, _ = harness.sort_key(lcid, locale_name, flags, source, source_count, 0)
            for capacity in sorted({0, 4096, max(measured[0], 0), max(measured[0] - 1, 0)}):
                mine, vista = harness.sort_key(lcid, locale_name, flags, source, source_count, capacity)
                totals["sort keys"] += 1
                if mine != vista:
                    note("sort keys", "flags %08X %r (%d) into %d bytes" % (flags, source, source_count, capacity),
                         "ExNls %r, Vista %r" % (mine[:2] + (mine[2][:max(mine[0], 0) + 4].hex(),),
                                                 vista[:2] + (vista[2][:max(vista[0], 0) + 4].hex(),)))

            # LCMapStringEx's checks, with any flags.
            flags, source, source_count, destination_kind, destination_count = mapping_check_case(rng, pieces)
            mine, vista = harness.map_checks(lcid, locale_name, flags, source, source_count, destination_kind,
                                             destination_count)
            totals["flag checks"] += 1
            if mine != vista:
                note("flag checks", "flags %08X source %r (%d) destination %s (%d)"
                     % (flags, source, source_count, destination_kind, destination_count),
                     "ExNls %r, Vista %r" % (mine, vista))
        print("locale %05X %-13s comparisons %d differ, sort keys %d differ, flag checks %d differ"
              % (lcid, locale_name, failures["comparisons"], failures["sort keys"], failures["flag checks"]))
        check(sum(failures.values()) == 0, "locale %05X (%s): every case as Vista's code answers it"
              % (lcid, locale_name), repr(failures))
    print("ran %(comparisons)d comparisons (%(set aside)d of them held to consistency: an expansion meeting a "
          "compression), %(sort keys)d sort keys, %(flag checks)d flag checks" % totals)

    # Vietnamese thorn, sorted as Vista means it: "th", the letter, then the
    # rest of the string (Vista reads past its expansion buffer instead).
    if any(lcid == 0x0042A for lcid, name in LOCALES):
        for first, second, expected in [("\u00fea", "tha", 2), ("\u00fea", "\u00fea", 2), ("\u00fea", "\u00feb", 1),
                                        ("\u00feb", "\u00fea", 3), ("\u00fea", "ta", 3), ("\u00de", "TH", 2)]:
            mine, vista = harness.compare(0x0042A, "vi-VN", LINGUISTIC_IGNORECASE, first, len(first), second,
                                          len(second))
            check(mine == (expected, 0xDEADBEEF), "vi-VN: %r against %r is %d" % (first, second, expected),
                  "ExNls %r (Vista %r)" % (mine, vista))
    return report()


if __name__ == "__main__":
    sys.exit(main())
